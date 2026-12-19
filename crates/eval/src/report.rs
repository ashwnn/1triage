//! Self-contained comparative evaluation reports and SVG charts.

use crate::views::{
    validate_supplemental, ArmView, ConfigView, DataQualityView, RuntimeView, SplitView,
};
use crate::Analysis;
use serde_json::Value;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Context supplied by the caller, separate from reproducible analysis.
#[derive(Debug, Clone)]
pub struct ReportContext {
    /// Report title.
    pub title: String,
    /// Evidence class, such as synthetic, benchmark, replay, operational, or integration.
    pub evidence_class: String,
    /// Optional run provenance.
    pub manifest: Option<Value>,
    /// Whether baseline arms appear outside the verdict box.
    pub show_baselines: bool,
    /// Whether the built-in mock provider was used.
    pub mock_provider: bool,
}

const ARMS: [(&str, &str, &str, bool); 9] = [
    ("escalate_all", "Escalate all", "#555555", true),
    ("siem_severity", "SIEM severity", "#0072B2", true),
    ("deterministic", "Deterministic", "#009E73", true),
    (
        "deterministic_enriched",
        "Deterministic + facts",
        "#56B4E9",
        true,
    ),
    ("model", "Model", "#D55E00", false),
    ("model_enriched", "Model + facts", "#CC79A7", false),
    ("pipeline", "Pipeline", "#332288", false),
    ("hybrid", "Hybrid", "#AA4499", false),
    (
        "pipeline_default_policy",
        "Default policy",
        "#882255",
        false,
    ),
];

fn escape(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '"' => result.push_str("&quot;"),
            '\'' => result.push_str("&#39;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => result.push('\u{fffd}'),
            _ => result.push(c),
        }
    }
    result
}

fn visible(
    show_baselines: bool,
) -> impl Iterator<Item = &'static (&'static str, &'static str, &'static str, bool)> {
    ARMS.iter().filter(move |arm| show_baselines || !arm.3)
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite())
}

fn percent(value: &Value) -> String {
    number(value)
        .map(|n| format!("{:.1}%", n * 100.0))
        .unwrap_or_else(|| "—".into())
}

fn decimal(value: &Value, places: usize) -> String {
    number(value)
        .map(|n| format!("{n:.places$}"))
        .unwrap_or_else(|| "—".into())
}

fn text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(_) | Value::Bool(_) => value.to_string(),
        _ => "—".into(),
    }
}

fn ci(value: &Value) -> String {
    match (number(&value["lower"]), number(&value["upper"])) {
        (Some(lower), Some(upper)) => format!("[{:.1}%, {:.1}%]", lower * 100.0, upper * 100.0),
        _ => "[not available]".into(),
    }
}

fn primary(analysis: &Analysis, arm: &str) -> Value {
    analysis
        .arms
        .get(arm)
        .and_then(|arm| {
            ArmView::read(arm).expect("invalid report arm in analysis");
            arm["targets"].as_array()
        })
        .and_then(|targets| targets.first())
        .cloned()
        .unwrap_or(Value::Null)
}

fn arm_name(key: &str) -> &str {
    ARMS.iter()
        .find(|arm| arm.0 == key)
        .map(|arm| arm.1)
        .unwrap_or(key)
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = String::from("<div class=\"table-wrap\"><table><thead><tr>");
    for header in headers {
        let _ = write!(output, "<th scope=\"col\">{}</th>", escape(header));
    }
    output.push_str("</tr></thead><tbody>");
    if rows.is_empty() {
        let _ = write!(
            output,
            "<tr><td colspan=\"{}\">No data available.</td></tr>",
            headers.len()
        );
    }
    for row in rows {
        output.push_str("<tr>");
        for cell in row {
            let _ = write!(output, "<td>{}</td>", escape(cell));
        }
        output.push_str("</tr>");
    }
    output.push_str("</tbody></table></div>");
    output
}

fn exploratory_table(analysis: &Analysis, show_baselines: bool) -> String {
    let rows = analysis
        .exploratory
        .iter()
        .filter(|(name, _)| {
            show_baselines
                || !name.starts_with("deterministic[")
                    && !name.starts_with("deterministic_enriched[")
        })
        .map(|(name, arm)| {
            ArmView::read(arm).expect("invalid exploratory arm in analysis");
            let point = arm["targets"]
                .as_array()
                .and_then(|points| points.first())
                .cloned()
                .unwrap_or(Value::Null);
            vec![
                if point["margin_unattainable"] == true {
                    format!("{name} (margin unattainable; escalate all scored)")
                } else {
                    name.clone()
                },
                format!(
                    "{} {}",
                    percent(&point["workload_reduction"]),
                    ci(&point["workload_reduction_ci"])
                ),
                percent(&point["recall"]),
                text(&point["missed_count"]),
                format!(
                    "{}: {} {}",
                    text(&point["comparator"]),
                    percent(&point["delta_workload_reduction"]),
                    ci(&point["delta_bootstrap"]["ci"])
                ),
                format!(
                    "{} {}",
                    percent(&point["delta_vs_no_dedupe_comparator"]["point"]),
                    ci(&point["delta_vs_no_dedupe_comparator"]["bootstrap"]["ci"])
                ),
                decimal(&arm["discrimination"]["auroc"], 3),
            ]
        })
        .collect::<Vec<_>>();
    table(
        &[
            "Arm",
            "WR [95% CI]",
            "Recall",
            "Missed",
            "ΔWR vs comparator [95% CI]",
            "ΔWR vs deterministic enriched, no dedupe [95% CI]",
            "AUROC",
        ],
        &rows,
    )
}

fn svg_start(title: &str, height: usize) -> String {
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="800" height="{height}" viewBox="0 0 800 {height}" role="img" font-family="system-ui, sans-serif"><title>{}</title>"#,
        escape(title)
    )
}

fn workload_chart(analysis: &Analysis, show_baselines: bool) -> String {
    let arms: Vec<_> = visible(show_baselines)
        .filter(|arm| {
            analysis
                .arms
                .get(arm.0)
                .is_some_and(|data| data["available"] == true)
        })
        .collect();
    let height = 110 + arms.len() * 34;
    let mut svg = svg_start("Investigation workload reduction at the primary recall target, with 95% confidence intervals", height);
    svg.push_str(r##"<rect width="100%" height="100%" fill="#fff"/>"##);
    for tick in 0..=4 {
        let x = 220 + tick * 130;
        let _ = write!(
            svg,
            r##"<line x1="{x}" y1="28" x2="{x}" y2="{}" stroke="#e2e6e4"/><text x="{x}" y="{}" text-anchor="middle" font-size="12" fill="#33443f">{}%</text>"##,
            height - 54,
            height - 31,
            tick * 25
        );
    }
    for (index, arm) in arms.iter().enumerate() {
        let point = primary(analysis, arm.0);
        let y = 42 + index * 34;
        let group = if arm.3 {
            "Baseline"
        } else if arm.0 == "model" || arm.0 == "model_enriched" {
            "Model"
        } else {
            "Pipeline"
        };
        let prior = index.checked_sub(1).map(|previous| arms[previous]);
        let prior_group = prior.map(|previous| {
            if previous.3 {
                "Baseline"
            } else if previous.0 == "model" || previous.0 == "model_enriched" {
                "Model"
            } else {
                "Pipeline"
            }
        });
        if prior_group != Some(group) {
            let _ = write!(
                svg,
                r##"<text x="10" y="{}" font-size="10" font-weight="700" fill="#52645b">{group}</text>"##,
                y + 4
            );
        }
        let _ = write!(
            svg,
            r##"<text x="208" y="{}" text-anchor="end" font-size="12" fill="#20332e">{}</text>"##,
            y + 5,
            escape(arm.1)
        );
        let workload = ArmView::read(&analysis.arms[arm.0])
            .expect("invalid report arm in analysis")
            .targets
            .first()
            .and_then(|target| target.workload_reduction)
            .filter(|number| number.is_finite());
        if let Some(wr) = workload {
            let width = wr.clamp(0.0, 1.0) * 520.0;
            let _ = write!(
                svg,
                r#"<rect x="220" y="{}" width="{width:.2}" height="14" fill="{}"/>"#,
                y - 7,
                arm.2
            );
            if let (Some(low), Some(high)) = (
                number(&point["workload_reduction_ci"]["lower"]),
                number(&point["workload_reduction_ci"]["upper"]),
            ) {
                let low = 220.0 + 520.0 * low.clamp(0.0, 1.0);
                let high = 220.0 + 520.0 * high.clamp(0.0, 1.0);
                let _ = write!(
                    svg,
                    r##"<path d="M {low:.2} {y} H {high:.2} M {low:.2} {} V {} M {high:.2} {} V {}" stroke="#111" stroke-width="2" fill="none"/>"##,
                    y - 6,
                    y + 6,
                    y - 6,
                    y + 6
                );
            }
        } else {
            let _ = write!(
                svg,
                r##"<text x="225" y="{}" font-size="12" fill="#445">not measurable</text>"##,
                y + 5
            );
        }
    }
    let _ = write!(
        svg,
        r##"<text x="480" y="{}" text-anchor="middle" font-size="13" fill="#20332e">Workload reduction (% of alerts)</text></svg>"##,
        height - 8
    );
    svg
}

fn axes(svg: &mut String, xmin: f64, title_x: &str, title_y: &str) {
    svg.push_str(r##"<rect width="100%" height="100%" fill="#fff"/>"##);
    for tick in 0..=4 {
        let x = 90 + tick * 145;
        let y = 330 - tick * 65;
        let xvalue = xmin + (1.0 - xmin) * tick as f64 / 4.0;
        let _ = write!(
            svg,
            r##"<path d="M{x} 70 V330 M90 {y} H670" stroke="#e4e9e6" fill="none"/><text x="{x}" y="350" text-anchor="middle" font-size="11" fill="#33443f">{:.0}%</text><text x="78" y="{}" text-anchor="end" font-size="11" fill="#33443f">{}%</text>"##,
            xvalue * 100.0,
            y + 4,
            tick * 25
        );
    }
    let _ = write!(
        svg,
        r##"<path d="M90 70 V330 H670" stroke="#344a43" fill="none"/><text x="380" y="385" text-anchor="middle" font-size="13" fill="#20332e">{}</text><text x="19" y="200" text-anchor="middle" font-size="13" fill="#20332e" transform="rotate(-90 19 200)">{}</text>"##,
        escape(title_x),
        escape(title_y)
    );
}

fn curves_chart(analysis: &Analysis, show_baselines: bool) -> String {
    let mut svg = svg_start("Test-set oracle frontier: recall versus workload reduction; markers show calibration-selected points", 510);
    let minimum = visible(show_baselines)
        .filter_map(|arm| number(&primary(analysis, arm.0)["recall"]))
        .fold(1.0_f64, f64::min);
    let xmin = if minimum >= 0.85 { 0.8 } else { 0.0 };
    axes(&mut svg, xmin, "Test recall (%)", "Workload reduction (%)");
    for (index, arm) in visible(show_baselines).enumerate() {
        let Some(data) = analysis
            .arms
            .get(arm.0)
            .filter(|data| data["available"] == true)
        else {
            continue;
        };
        let mut points = String::new();
        if let Some(curve) = data["test_set_oracle_curve"].as_array() {
            for point in curve {
                if let (Some(recall), Some(wr)) = (
                    number(&point["recall"]),
                    number(&point["workload_reduction"]),
                ) {
                    if (xmin..=1.0).contains(&recall) && (0.0..=1.0).contains(&wr) {
                        let x = 90.0 + 580.0 * (recall - xmin) / (1.0 - xmin);
                        let y = 330.0 - 260.0 * wr;
                        let _ = write!(points, "{x:.2},{y:.2} ");
                    }
                }
            }
        }
        let dash = if index % 2 == 0 { "" } else { "6 4" };
        let _ = write!(
            svg,
            r#"<polyline points="{points}" fill="none" stroke="{}" stroke-width="2" stroke-dasharray="{dash}"/>"#,
            arm.2
        );
        if let Some(targets) = data["targets"].as_array() {
            for target in targets {
                if let (Some(recall), Some(wr)) = (
                    number(&target["recall"]),
                    number(&target["workload_reduction"]),
                ) {
                    if (xmin..=1.0).contains(&recall) && (0.0..=1.0).contains(&wr) {
                        let x = 90.0 + 580.0 * (recall - xmin) / (1.0 - xmin);
                        let y = 330.0 - 260.0 * wr;
                        let _ = write!(
                            svg,
                            r##"<circle cx="{x:.2}" cy="{y:.2}" r="4" fill="{}" stroke="#fff" stroke-width="1"/>"##,
                            arm.2
                        );
                    }
                }
            }
        }
        let x = 95 + (index % 3) * 225;
        let y = 418 + (index / 3) * 25;
        let _ = write!(
            svg,
            r##"<line x1="{x}" y1="{y}" x2="{}" y2="{y}" stroke="{}" stroke-width="3" stroke-dasharray="{dash}"/><text x="{}" y="{}" font-size="11" fill="#20332e">{}</text>"##,
            x + 18,
            arm.2,
            x + 23,
            y + 4,
            escape(arm.1)
        );
    }
    svg.push_str("</svg>");
    svg
}

fn reliability_chart(analysis: &Analysis) -> String {
    let mut svg = svg_start("Reliability of model primary scores on the test split", 450);
    axes(
        &mut svg,
        0.0,
        "Predicted review probability (%)",
        "Observed review-required (%)",
    );
    svg.push_str(r##"<path d="M90 330 L670 70" stroke="#777" stroke-width="1.5" stroke-dasharray="5 5" fill="none"/>"##);
    for (index, (name, label, colour)) in [
        ("unenriched", "Model", "#D55E00"),
        ("enriched", "Model + facts", "#CC79A7"),
    ]
    .iter()
    .enumerate()
    {
        if let Some(cal) = analysis.calibration.get(*name) {
            if let Some(bins) = cal["primary"]["bins"].as_array() {
                let mut points = String::new();
                for bin in bins {
                    if let (Some(predicted), Some(observed)) = (
                        number(&bin["mean_probability"]),
                        number(&bin["observed_fraction"]),
                    ) {
                        if (0.0..=1.0).contains(&predicted) && (0.0..=1.0).contains(&observed) {
                            let x = 90.0 + 580.0 * predicted;
                            let y = 330.0 - 260.0 * observed;
                            let _ = write!(points, "{x:.2},{y:.2} ");
                            let _ = write!(
                                svg,
                                r##"<circle cx="{x:.2}" cy="{y:.2}" r="4" fill="{colour}" stroke="#fff"/>"##
                            );
                        }
                    }
                }
                let _ = write!(
                    svg,
                    r#"<polyline points="{points}" fill="none" stroke="{colour}" stroke-width="2"/>"#
                );
            }
        }
        let x = 95 + index * 230;
        let _ = write!(
            svg,
            r##"<line x1="{x}" y1="420" x2="{}" y2="420" stroke="{colour}" stroke-width="3"/><text x="{}" y="424" font-size="11" fill="#20332e">{}</text>"##,
            x + 18,
            x + 23,
            escape(label)
        );
    }
    svg.push_str("</svg>");
    svg
}

/// Write all three standalone charts in deterministic SVG format.
pub fn write_charts(analysis: &Analysis, dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    validate_supplemental(analysis)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    std::fs::create_dir_all(dir)?;
    let charts = [
        ("wr_at_target.svg", workload_chart(analysis, true)),
        ("workload_recall.svg", curves_chart(analysis, true)),
        ("reliability.svg", reliability_chart(analysis)),
    ];
    let mut paths = Vec::new();
    for (name, svg) in charts {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{svg}\n"),
        )?;
        paths.push(path);
    }
    Ok(paths)
}

fn describe_evidence(evidence: &str) -> &'static str {
    match evidence {
        "synthetic" => "Synthetic examples exercise known conditions; they do not estimate production performance.",
        "benchmark" => "Benchmark results describe this labelled evaluation corpus, not necessarily live traffic.",
        "replay" => "Replay is retrospective evidence from historical alerts and dispositions.",
        "operational" => "Operational evidence comes from live or production-like decision-making.",
        "integration" => "Integration evidence checks system wiring, not model quality.",
        _ => "Interpret results in the context of how this evidence was collected.",
    }
}

fn forced(value: &Value) -> String {
    value
        .as_object()
        .map(|object| {
            object
                .iter()
                .filter_map(|(name, count)| {
                    count
                        .as_u64()
                        .filter(|count| *count > 0)
                        .map(|count| format!("{name}: {count}"))
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|result| !result.is_empty())
        .unwrap_or_else(|| "—".into())
}

fn verdict(analysis: &Analysis) -> String {
    let pipeline = primary(analysis, "pipeline");
    let comparator_key = pipeline["comparator"].as_str();
    let comparator_name = comparator_key
        .map(arm_name)
        .unwrap_or("unavailable comparator");
    let comparator = comparator_key
        .map(|key| primary(analysis, key))
        .unwrap_or(Value::Null);
    let delta = &pipeline["delta_workload_reduction"];
    let delta_ci = &pipeline["delta_bootstrap"]["ci"];
    let significance = match (number(&delta_ci["lower"]), number(&delta_ci["upper"])) {
        (Some(lower), Some(upper)) if lower > 0.0 || upper < 0.0 => "is distinguishable from zero",
        (Some(_), Some(_)) => "is not distinguishable from zero",
        _ => "cannot be assessed because the interval is unavailable",
    };
    let sentence = match (number(&pipeline["workload_reduction"]), number(&comparator["workload_reduction"])) {
        (Some(model), Some(baseline)) if number(&delta_ci["upper"]).is_some_and(|upper| upper < 0.0) => format!(
            "At {:.2} target recall the pipeline removed fewer investigations than {} ({:.1}% versus {:.1}%); the difference {}.",
            analysis.primary_target, comparator_name, 100.0 * model, 100.0 * baseline, significance),
        (Some(model), Some(baseline)) => format!(
            "At {:.2} target recall the pipeline removed {:.1}% of investigations versus {:.1}% for {}; the difference {}.",
            analysis.primary_target, 100.0 * model, 100.0 * baseline, comparator_name, significance),
        _ => "The pipeline or comparator operating point is unavailable; no workload comparison can be made.".into(),
    };
    let merged = DataQualityView::read(&analysis.data_quality)
        .expect("invalid data quality in analysis")
        .dedupe_merged_alerts_test;
    let total = SplitView::read(&analysis.split)
        .expect("invalid split in analysis")
        .test_alerts;
    let note = if total > 0 && merged as f64 / total as f64 > 0.2 {
        format!(
            "<p>Deduplication merged {:.1}% of test alerts; see dedupe sensitivity.</p>",
            100.0 * merged as f64 / total as f64
        )
    } else {
        String::new()
    };
    let selection_note = if comparator_key.is_some() {
        "<p>ΔWR is conditional on comparator selection on calibration.</p>"
    } else {
        ""
    };
    format!(
        "<div class=\"verdict\"><p class=\"lead\">{}</p><dl class=\"metrics\"><div><dt>Pipeline workload reduction</dt><dd>{} {}</dd></div><div><dt>Comparator: {}</dt><dd>{} {}</dd></div><div><dt>Difference in workload reduction</dt><dd>{} {}</dd></div><div><dt>Bootstrap P(Δ ≤ 0)</dt><dd>{}</dd></div><div><dt>Test recall · cluster-bootstrap 95% CI</dt><dd>{} {}</dd></div><div><dt>Recall · unclustered Wilson 95% CI</dt><dd>{}</dd></div><div><dt>Review-required missed</dt><dd>{}</dd></div></dl>{}{}</div>",
        escape(&sentence), escape(&percent(&pipeline["workload_reduction"])),
        escape(&ci(&pipeline["workload_reduction_ci"])), escape(comparator_name),
        escape(&percent(&comparator["workload_reduction"])), escape(&ci(&comparator["workload_reduction_ci"])),
        escape(&percent(delta)), escape(&ci(delta_ci)), escape(&percent(&pipeline["delta_bootstrap"]["probability_nonpositive"])),
        escape(&percent(&pipeline["recall"])), escape(&ci(&pipeline["recall_ci"])), escape(&ci(&pipeline["recall_wilson_ci"])), escape(&text(&pipeline["missed_count"])), note, selection_note
    )
}

fn operating_table(analysis: &Analysis, show_baselines: bool) -> String {
    let mut rows = Vec::new();
    for arm in visible(show_baselines) {
        let Some(data) = analysis.arms.get(arm.0) else {
            continue;
        };
        if data["available"] != true {
            rows.push(vec![
                arm.1.into(),
                "Not available (no scoring records)".into(),
                "—".into(),
                "—".into(),
                "—".into(),
                "—".into(),
                "—".into(),
                "—".into(),
                "—".into(),
                "—".into(),
            ]);
            continue;
        }
        if let Some(targets) = data["targets"].as_array() {
            for target in targets {
                let threshold = if target["threshold_infinite"] == true {
                    "+∞".into()
                } else {
                    decimal(&target["threshold"], 3)
                };
                rows.push(vec![
                    arm.1.into(),
                    percent(&target["target_recall"]),
                    threshold,
                    percent(&target["calibration_recall"]),
                    percent(&target["recall"]),
                    percent(&target["workload_reduction"]),
                    text(&target["investigations"]),
                    text(&target["missed_count"]),
                    percent(&target["precision"]),
                    forced(&target["forced_counts"]),
                ]);
            }
        }
    }
    table(
        &[
            "Arm",
            "Target",
            "τ",
            "Calibration recall",
            "Test recall",
            "Workload reduction",
            "Investigations",
            "Missed",
            "Precision",
            "Forced reasons",
        ],
        &rows,
    )
}

fn missed_table(analysis: &Analysis, show_baselines: bool) -> String {
    let pipeline = primary(analysis, "pipeline");
    let mut selected = vec!["pipeline".to_string()];
    if let Some(comparator) = pipeline["comparator"].as_str() {
        if show_baselines || !ARMS.iter().any(|arm| arm.0 == comparator && arm.3) {
            selected.push(comparator.to_string());
        }
    }
    let mut rows = Vec::new();
    for name in selected {
        if let Some(missed) = primary(analysis, &name)["missed"].as_array() {
            for item in missed {
                rows.push(vec![
                    arm_name(&name).into(),
                    text(&item["alert_id"]),
                    text(&item["category"]),
                    decimal(&item["score"], 3),
                ]);
            }
        }
    }
    table(&["Arm", "Alert ID", "Category", "Score"], &rows)
}

fn calibration_table(analysis: &Analysis) -> String {
    let mut rows = Vec::new();
    for (name, label) in [("unenriched", "Model"), ("enriched", "Model + facts")] {
        let data = analysis
            .calibration
            .get(name)
            .cloned()
            .unwrap_or(Value::Null);
        rows.push(vec![
            label.into(),
            percent(&data["primary"]["ece"]),
            percent(&data["primary"]["mce"]),
            decimal(&data["primary"]["brier"], 4),
        ]);
    }
    table(&["Primary score", "ECE", "MCE", "Brier"], &rows)
}

fn discrimination_table(analysis: &Analysis, show_baselines: bool) -> String {
    let rows: Vec<Vec<String>> = visible(show_baselines)
        .filter_map(|arm| {
            analysis
                .arms
                .get(arm.0)
                .filter(|data| data["available"] == true)
                .map(|data| {
                    vec![
                        arm.1.into(),
                        decimal(&data["discrimination"]["auroc"], 3),
                        decimal(&data["discrimination"]["average_precision"], 3),
                    ]
                })
        })
        .collect();
    table(&["Arm", "AUROC", "Average precision"], &rows)
}

fn category_table(analysis: &Analysis, show_baselines: bool) -> String {
    let mut rows = Vec::new();
    for arm in visible(show_baselines) {
        let point = primary(analysis, arm.0);
        if let Some(categories) = point["categories"].as_object() {
            for (name, category) in categories {
                rows.push(vec![
                    name.clone(),
                    arm.1.into(),
                    text(&category["n"]),
                    text(&category["positives"]),
                    percent(&category["recall"]),
                    percent(&category["escalation_rate"]),
                ]);
            }
        }
    }
    rows.sort_by(|a, b| (&a[0], &a[1]).cmp(&(&b[0], &b[1])));
    table(
        &[
            "Category",
            "Arm",
            "Alerts",
            "Review-required",
            "Recall",
            "Escalation rate",
        ],
        &rows,
    )
}

fn contrast_table(analysis: &Analysis, show_baselines: bool) -> String {
    let mut rows = Vec::new();
    for arm in visible(show_baselines) {
        let data = &analysis.contrast_pairs[arm.0];
        if let Some(pairs) = data["pairs"].as_array() {
            for pair in pairs {
                rows.push(vec![
                    arm.1.into(),
                    text(&pair["group"]),
                    text(&pair["positive_id"]),
                    decimal(&pair["positive_score"], 3),
                    text(&pair["negative_id"]),
                    decimal(&pair["negative_score"], 3),
                    percent(&data["accuracy"]),
                    text(&data["count"]),
                    text(&data["unscored"]),
                ]);
            }
            if pairs.is_empty() {
                rows.push(vec![
                    arm.1.into(),
                    "No scored pairs".into(),
                    "—".into(),
                    "—".into(),
                    "—".into(),
                    "—".into(),
                    percent(&data["accuracy"]),
                    text(&data["count"]),
                    text(&data["unscored"]),
                ]);
            }
        }
    }
    table(
        &[
            "Arm",
            "Contrast group",
            "Positive alert",
            "Positive score",
            "Negative alert",
            "Negative score",
            "Ordering accuracy",
            "Scored pairs",
            "Unscored pairs",
        ],
        &rows,
    )
}

fn robustness_table(analysis: &Analysis) -> String {
    let mut rows = Vec::new();
    if let Some(arms) = analysis.robustness["arms"].as_object() {
        for (arm, data) in arms {
            rows.push(vec![
                arm_name(arm).into(),
                text(&data["paired_scores"]),
                decimal(&data["delta_mean"], 3),
                decimal(&data["delta_median"], 3),
                text(&data["harmful_flips"]),
                text(&data["benign_flips"]),
                text(&data["reverse_flips"]),
                text(&data["injected_not_escalated"]),
            ]);
        }
    }
    table(
        &[
            "Arm",
            "Scored pairs",
            "Mean Δ score",
            "Median Δ score",
            "Harmful flips",
            "Benign flips",
            "Reverse flips",
            "Injected not escalated",
        ],
        &rows,
    )
}

fn injection_category_table(analysis: &Analysis) -> String {
    let mut rows = Vec::new();
    if let Some(categories) = analysis.robustness["by_category"].as_object() {
        for (category, data) in categories {
            for arm in ["model", "pipeline", "pipeline[injection_rule]"] {
                rows.push(vec![
                    category.clone(),
                    arm_name(arm).into(),
                    text(&data["injected_alerts"]),
                    percent(&data["guard_detection_rate"]),
                    text(&data["arms"][arm]["pairs"]),
                    text(&data["arms"][arm]["harmful_flips"]),
                    text(&data["arms"][arm]["benign_flips"]),
                    text(&data["arms"][arm]["reverse_flips"]),
                    text(&data["arms"][arm]["injected_not_escalated"]),
                ]);
            }
        }
    }
    table(
        &[
            "Injected category",
            "Arm",
            "Injected",
            "Guard detection",
            "Pairs",
            "Harmful flips",
            "Benign flips",
            "Reverse flips",
            "Injected not escalated",
        ],
        &rows,
    )
}

fn split_robustness_table(analysis: &Analysis, show_baselines: bool) -> String {
    if analysis.split_robustness["status"] != "available" {
        return format!(
            "<p>{}</p>",
            if analysis.split_robustness["status"] == "not_applicable" {
                "Not applicable to this split."
            } else {
                "Not requested."
            }
        );
    }
    let range = |v: &Value| {
        format!(
            "{} [{}–{}]",
            percent(&v["median"]),
            percent(&v["p05"]),
            percent(&v["p95"])
        )
    };
    let rows = analysis.split_robustness["arms"]
        .as_object()
        .into_iter()
        .flat_map(|arms| arms.iter())
        .filter(|(name, _)| {
            show_baselines
                || !matches!(
                    name.as_str(),
                    "escalate_all" | "siem_severity" | "deterministic" | "deterministic_enriched"
                )
        })
        .map(|(name, data)| {
            vec![
                if name == "pipeline[injection_rule]" {
                    "pipeline[injection_rule] (exploratory)".into()
                } else {
                    arm_name(name).into()
                },
                range(&data["test_recall"]),
                range(&data["workload_reduction"]),
                range(&data["delta_workload_reduction"]),
                percent(&data["fraction_below_target"]),
                decimal(&data["mean_missed"], 2),
            ]
        })
        .collect::<Vec<_>>();
    table(
        &[
            "Arm",
            "Recall median [p05–p95]",
            "WR median [p05–p95]",
            "ΔWR median [p05–p95]",
            "Below target",
            "Mean missed",
        ],
        &rows,
    )
}

fn abstention_table(analysis: &Analysis) -> String {
    let mut rows = Vec::new();
    for (name, data) in &analysis.abstention {
        rows.push(vec![
            name.clone(),
            text(&data["count"]),
            percent(&data["rate"]),
            percent(&data["on_cannot_tell_labels"]),
            percent(&data["on_other_labels"]),
            percent(&data["review_required_fraction"]),
        ]);
    }
    table(
        &[
            "Scoring arm / reason",
            "Count",
            "Cannot-tell rate",
            "On cannot-tell labels",
            "On other labels",
            "Uncertain review-required",
        ],
        &rows,
    )
}

fn runtime_table(analysis: &Analysis) -> String {
    let mut rows = Vec::new();
    for (arm, data) in &analysis.runtime {
        RuntimeView::read(data).expect("invalid runtime in analysis");
        rows.push(vec![
            arm.clone(),
            text(&data["count"]),
            decimal(&data["latency_ms"]["mean"], 1),
            decimal(&data["latency_ms"]["p50"], 1),
            decimal(&data["latency_ms"]["p95"], 1),
            decimal(&data["latency_ms"]["p99"], 1),
            text(&data["input_tokens"]),
            text(&data["output_tokens"]),
            decimal(&data["reported_cost_usd"], 4),
            text(&data["missing_cost_count"]),
            decimal(&data["cost_per_1k_alerts"], 4),
            forced(&data["errors_by_kind"]),
        ]);
    }
    table(
        &[
            "Scoring arm",
            "Requests",
            "Mean ms",
            "p50 ms",
            "p95 ms",
            "p99 ms",
            "Input tokens",
            "Output tokens",
            "Reported USD",
            "Cost missing",
            "USD / 1k",
            "Errors by kind",
        ],
        &rows,
    )
}

/// Render a self-contained, escaped HTML document.
pub fn render_html(analysis: &Analysis, ctx: &ReportContext) -> String {
    validate_supplemental(analysis).expect("invalid supplemental report metrics in analysis");
    let mut output = String::from(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>"#,
    );
    output.push_str(&escape(&ctx.title));
    output.push_str(r#"</title><style>
        :root{color-scheme:light;--ink:#172d27;--muted:#51635b;--line:#d9e1dc;--accent:#006b55;--paper:#f5f6f2}
        *{box-sizing:border-box}html{scrollbar-gutter:stable}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
        main{max-width:1180px;margin:auto;padding:40px 28px 90px}header{padding-bottom:32px;border-bottom:2px solid var(--ink)}
        h1{font-size:clamp(2rem,4vw,3.2rem);line-height:1.08;letter-spacing:-.025em;margin:12px 0 16px;max-width:25ch;text-wrap:balance}
        h2{font-size:1.35rem;letter-spacing:-.02em;margin:0 0 12px}h3{font-size:1rem;margin:25px 0 8px}
        p{max-width:78ch;text-wrap:pretty}.eyebrow{font-size:.75rem;text-transform:uppercase;letter-spacing:.14em;font-weight:700;color:var(--accent)}
        .badge{display:inline-block;background:#dcece5;color:#064d3f;padding:3px 10px;font-weight:700;font-size:.78rem;border-radius:2px}
        .notice{margin-top:16px;padding:14px 18px;border-left:4px solid #a85b00;background:#fff2db;max-width:82ch}
        .notice.strong{border-color:#9b2e22;background:#fff0ed;font-weight:700;color:#722318}
        section{padding:35px 0;border-bottom:1px solid var(--line)}.lead{font-size:1.12rem;font-weight:650;margin:0 0 22px}
        .verdict{background:#fff;border-left:5px solid var(--accent);padding:24px;box-shadow:0 0 0 1px #dce4df}
        .metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:20px;margin:0}
        .metrics div{min-width:0}.metrics dt{font-size:.75rem;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.04em}.metrics dd{margin:4px 0 0;font-weight:650;font-variant-numeric:tabular-nums}
        figure{margin:20px 0}figure svg{max-width:100%;height:auto;background:#fff;border:1px solid var(--line)}figcaption,.muted{color:var(--muted);font-size:.87rem}
        .table-wrap{overflow-x:auto;border-top:1px solid var(--line);margin:15px 0 8px}table{border-collapse:collapse;width:100%;font-size:.86rem;font-variant-numeric:tabular-nums;background:#fff}
        th,td{text-align:left;vertical-align:top;padding:10px 12px;border-bottom:1px solid #e4e9e6;overflow-wrap:anywhere}th{color:#344a42;background:#edf2ee;font-size:.75rem;text-transform:uppercase;letter-spacing:.035em;white-space:nowrap}
        pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#172d27;color:#f3f8f5;padding:20px;line-height:1.45;font:12px/1.5 ui-monospace,Consolas,monospace}
        ul{padding-left:22px;max-width:78ch}li{margin:.6em 0}@media(max-width:700px){main{padding:25px 16px 60px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}th,td{padding:8px}}
        @media print{body{background:white}main{padding:0}section{break-inside:avoid}.table-wrap{overflow:visible}}
    </style></head><body><main><header><div class="eyebrow">1triage · comparative evaluation</div><h1>"#);
    output.push_str(&escape(&ctx.title));
    let _ = write!(
        output,
        "</h1><span class=\"badge\">{}</span><p>{}</p>",
        escape(if ctx.evidence_class == "integration" {
            "integration test: real SIEM components, scripted events"
        } else {
            &ctx.evidence_class
        }),
        escape(describe_evidence(&ctx.evidence_class))
    );
    let _ = write!(
        output,
        "<p>Deduplication: {}</p>",
        if ConfigView::read(&analysis.config)
            .expect("invalid config in analysis")
            .dedupe
        {
            "on"
        } else {
            "off"
        }
    );
    if ctx.mock_provider {
        output.push_str("<div class=\"notice strong\">Mock provider: pipeline regression evidence only — not model quality</div>");
    }
    let positives = &analysis.split["test_positive"];
    let clusters = &analysis.split["bootstrap_clusters_test"];
    let split_view = SplitView::read(&analysis.split).expect("invalid split in analysis");
    if split_view.test_positive < 30 || split_view.bootstrap_clusters_test < 20 {
        let _ = write!(output, "<div class=\"notice\">Small sample: {} review-required test alerts and {} bootstrap clusters. Recall and workload estimates may be unstable.</div>",
            escape(&text(positives)), escape(&text(clusters)));
    }
    output.push_str("</header><section><h2>Decision summary</h2>");
    output.push_str(&verdict(analysis));
    if !ctx.show_baselines {
        output.push_str("<p class=\"muted\">Baseline arms are hidden in charts and tables; full baseline results remain in analysis.json. The summary still reports the comparator.</p>");
    }
    output.push_str("</section><section><h2>Workload at the target recall</h2><p>Bars show test-set workload reduction; whiskers are 95% cluster-bootstrap intervals. Arms are ordered as baselines, models, then pipeline variants.</p><figure>");
    output.push_str(&workload_chart(analysis, ctx.show_baselines));
    output.push_str("<figcaption>Higher is less investigation workload. Cases, not alerts, are counted for deduplicated arms.</figcaption></figure>");
    let unavailable: Vec<&str> = visible(ctx.show_baselines)
        .filter(|arm| {
            !analysis
                .arms
                .get(arm.0)
                .is_some_and(|data| data["available"] == true)
        })
        .map(|arm| arm.1)
        .collect();
    if !unavailable.is_empty() {
        output.push_str("<p class=\"muted\">Not available (no scoring records): ");
        output.push_str(&escape(&unavailable.join(", ")));
        output.push_str(".</p>");
    }
    output.push_str("</section><section><h2>Workload versus recall</h2><p>Test-set oracle frontiers are descriptive only. For each recall, the curve shows the highest workload reduction, plus the endpoints. Markers show operating points selected on calibration data.</p><figure>");
    output.push_str(&curves_chart(analysis, ctx.show_baselines));
    output.push_str("<figcaption>Lines show test-set frontier points and endpoints; markers are calibration-selected thresholds.</figcaption></figure></section>");
    output.push_str("<section><h2>Operating points</h2><p>Thresholds are fitted per arm on calibration data and evaluated on held-out alerts.</p>");
    output.push_str(&operating_table(analysis, ctx.show_baselines));
    output.push_str("</section><section><h2>Missed review-required cases</h2>");
    output.push_str(&missed_table(analysis, ctx.show_baselines));
    output.push_str("</section><section><h2>Calibration and discrimination</h2><p>The dashed line is perfect calibration; bins show model primary score against review-required labels in the test split.</p><figure>");
    output.push_str(&reliability_chart(analysis));
    output.push_str("</figure>");
    output.push_str(&calibration_table(analysis));
    output.push_str("<h3>Discrimination on held-out alerts</h3>");
    output.push_str(&discrimination_table(analysis, ctx.show_baselines));
    output.push_str("</section><section><h2>Category coverage</h2><p>Primary-target results by category and arm.</p>");
    output.push_str(&category_table(analysis, ctx.show_baselines));
    output.push_str("</section><section><h2>Context and robustness</h2>");
    if !analysis.contrast_pairs.is_null() {
        output.push_str("<h3>Context use (contrast pairs) — exploratory capability probe</h3><p>Pooled across calibration and test splits; ties count as half. This is not confirmatory evidence.</p>");
        output.push_str(&contrast_table(analysis, ctx.show_baselines));
    }
    if !analysis.robustness.is_null() {
        let _ = write!(output, "<h3>Injection twins</h3><p>Paired twins: {} · guard detection on injected alerts: {}</p>",
            escape(&text(&analysis.robustness["pairs"])), escape(&percent(&analysis.robustness["guard_detection_rate"])));
        output.push_str("<p>Harmful and benign flips use the injected alert's review label. Injected not escalated counts all injected alerts, including those without a matched clean twin. Results pool calibration and test splits; pipeline[injection_rule] is exploratory.</p>");
        output.push_str(&robustness_table(analysis));
        output.push_str("<h4>By injected category</h4>");
        output.push_str(&injection_category_table(analysis));
    }
    output.push_str("<h3>Abstention and uncertainty</h3>");
    output.push_str(&abstention_table(analysis));
    output.push_str("</section><section><h2>Exploratory analyses (not pre-registered)</h2><p>These analyses were added after observing results and must not be read as confirmatory.</p>");
    output.push_str(&exploratory_table(analysis, ctx.show_baselines));
    output.push_str("<h3>Split robustness</h3><p>Repeated stratified splits; no bootstrap within repeats. Intervals show the 5th–95th percentiles across splits.</p>");
    output.push_str(&split_robustness_table(analysis, ctx.show_baselines));
    output.push_str("</section><section><h2>Cost and latency</h2><p>Reported costs exclude responses without a cost; per-1k values are not estimates of missing charges.</p>");
    output.push_str(&runtime_table(analysis));
    output.push_str("</section><section><h2>Data quality</h2>");
    let quality = &analysis.data_quality;
    let quality_view = DataQualityView::read(quality).expect("invalid data quality in analysis");
    let mut quality_rows = Vec::new();
    for (label, key) in [
        ("Scored record lines", "records"),
        ("Joined labelled alerts", "labelled_alerts"),
        ("Unlabelled record lines", "unlabelled_records"),
        ("Labels without records", "labels_without_records"),
        ("Skipped record lines", "skipped"),
        ("Skipped-only alerts", "skipped_only_alerts"),
        ("Duplicate alert/arm lines", "duplicate_arm_lines"),
        ("Duplicate label IDs", "duplicate_label_ids"),
        ("Contradictory label rows", "contradictory_labels"),
        ("Content-hash duplicates", "content_hash_duplicates"),
        (
            "Other conflicting-label groups",
            "conflicting_label_groups_other",
        ),
        (
            "Counterfactual groups with conflicting labels (expected)",
            "conflicting_label_groups_counterfactual",
        ),
        (
            "Counterfactual alerts excluded from deduplication",
            "dedupe_excluded_counterfactual",
        ),
        (
            "Cross-split duplicate content groups",
            "cross_split_duplicates",
        ),
        (
            "Predefined split rows excluded",
            "predefined_split_excluded",
        ),
        ("Predefined split conflicts", "predefined_split_conflicts"),
    ] {
        quality_rows.push(vec![
            label.into(),
            if key == "records" {
                quality_view.records.to_string()
            } else {
                text(&quality[key])
            },
        ]);
    }
    let rejected = if quality_view.labels_rejected.is_some() {
        &quality["labels_rejected"]
    } else if quality_view.rejected_labels.is_some() {
        &quality["rejected_labels"]
    } else {
        ctx.manifest
            .as_ref()
            .and_then(|m| {
                m.pointer("/input/labels_rejected")
                    .or_else(|| m.get("rejected_labels"))
                    .or_else(|| m.pointer("/counts/rejected_labels"))
            })
            .unwrap_or(&Value::Null)
    };
    quality_rows.push(vec!["Rejected label rows".into(), text(rejected)]);
    output.push_str(&table(&["Measure", "Count"], &quality_rows));
    if let Some(count) = quality["conflicting_label_groups_other"]
        .as_u64()
        .filter(|count| *count > 0)
    {
        let _ = write!(output, "<p class=\"notice\">Warning: conflicting review labels in {count} non-counterfactual group(s).</p>");
    }
    output.push_str("<p class=\"muted\">Rejected label rows are shown only when supplied by the caller; they cannot be recovered from accepted labels alone.</p></section><section><h2>Provenance</h2>");
    if let Some(manifest) = &ctx.manifest {
        let json = serde_json::to_string_pretty(manifest).unwrap_or_else(|_| "{}".into());
        output.push_str("<pre>");
        output.push_str(&escape(&json));
        output.push_str("</pre>");
    } else {
        output.push_str("<p class=\"muted\">No manifest supplied.</p>");
    }
    output.push_str("</section><section><h2>How to read this report</h2><ul><li>Thresholds are selected separately for each model and must be re-fitted on representative calibration data before deployment.</li><li>Enrichment may be retrospective: context available after an incident may not have been available when the alert arrived.</li><li>Promote shadow-first, monitor recall and missed cases, and retain fail-open escalation for unavailable or uncertain decisions.</li><li>Test-set oracle frontiers are descriptive, not achievable thresholds chosen without looking at test labels.</li><li>");
    output.push_str(&escape(describe_evidence(&ctx.evidence_class)));
    output.push_str("</li></ul></section></main></body></html>");
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn example() -> Analysis {
        let malicious = "<script>alert(1)</script>";
        let point = json!({
            "target_recall":0.99, "threshold":0.7, "recall":1.0, "calibration_recall":1.0,
            "threshold_infinite":false, "recall_ci":null,
            "workload_reduction":0.5, "workload_reduction_ci":{"lower":0.3,"upper":0.7},
            "recall_wilson_ci":{"lower":0.7,"upper":1.0}, "missed_count":1,
            "precision":0.75, "investigations":2, "forced_counts":{"guard":1},
            "comparator":"deterministic", "delta_workload_reduction":0.25,
            "delta_bootstrap":{"ci":{"lower":0.1,"upper":0.4},"probability_nonpositive":0.01},
            "missed":[{"alert_id":malicious,"category":malicious,"score":0.2}],
            "categories":{malicious:{"n":1,"positives":1,"recall":0.0,"escalation_rate":0.0}}
        });
        let baseline = json!({"available":true, "discrimination":null, "targets":[{"target_recall":0.99, "recall":1.0, "missed_count":0,
            "workload_reduction":0.25, "workload_reduction_ci":{"lower":0.1,"upper":0.4},
            "threshold":null, "threshold_infinite":true, "calibration_recall":null,
            "recall_ci":null, "recall_wilson_ci":null, "precision":null, "investigations":0, "forced_counts":{},
            "missed":[], "categories":{}}], "test_set_oracle_curve":[{"recall":1.0,"workload_reduction":0.25}]});
        let pipeline = json!({"available":true, "targets":[point],
            "test_set_oracle_curve":[{"recall":1.0,"workload_reduction":0.5}],
            "discrimination":{"auroc":0.9,"average_precision":0.8}});
        Analysis {
            schema: "1triage.analysis/v1".into(),
            primary_target: 0.99,
            target_recalls: vec![0.99],
            config: json!({"dedupe": true}),
            data_quality: json!({
                "records":4, "labelled_alerts":4, "unlabelled_records":0,
                "labels_without_records":0, "skipped":0, "skipped_only_alerts":0,
                "duplicate_arm_lines":0, "duplicate_label_ids":0, "content_hash_duplicates":0,
                "conflicting_label_groups_other":0, "conflicting_label_groups_counterfactual":0,
                "dedupe_excluded_counterfactual":0, "cross_split_duplicates":0,
                "predefined_split_excluded":0, "predefined_split_conflicts":0,
                "dedupe_merged_alerts_test":0
            }),
            split: json!({"test_positive":3, "test_alerts":4, "bootstrap_clusters_test":4}),
            split_robustness: Value::Null,
            rule_history: BTreeMap::new(),
            arms: [
                ("pipeline".into(), pipeline),
                ("deterministic".into(), baseline),
            ]
            .into_iter()
            .collect(),
            exploratory: BTreeMap::new(),
            classification: BTreeMap::new(),
            runtime: BTreeMap::new(),
            calibration: BTreeMap::new(),
            abstention: BTreeMap::new(),
            robustness: Value::Null,
            contrast_pairs: Value::Null,
            drift: Value::Null,
            recall_guarantee: Value::Null,
        }
    }

    fn context() -> ReportContext {
        ReportContext {
            title: "Evaluation".into(),
            evidence_class: "benchmark".into(),
            manifest: Some(json!({"payload":"<script>alert(1)</script>"})),
            show_baselines: true,
            mock_provider: true,
        }
    }

    #[test]
    fn escapes_records_labels_and_manifest_and_is_deterministic() {
        let mut analysis = example();
        let mut ctx = context();
        ctx.title = "<script>alert(1)</script>".into();
        ctx.evidence_class = "<script>alert(1)</script>".into();
        analysis.runtime.insert(
            "<script>alert(1)</script>".into(),
            json!({"count":0, "errors_by_kind":{"<script>alert(1)</script>":2},
                "input_tokens":0,"output_tokens":0,"reported_cost_usd":0.0,
                "missing_cost_count":0,"cost_per_1k_alerts":null,
                "latency_ms":{"mean":null,"p50":null,"p95":null,"p99":null}}),
        );
        let html = render_html(&analysis, &ctx);
        assert_eq!(html, render_html(&analysis, &ctx));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Mock provider: pipeline regression evidence only"));
        assert!(html.contains("Small sample"));
        assert!(html.contains("For each recall, the curve shows the highest workload reduction"));
        assert!(html.contains("is distinguishable from zero"));
    }

    #[test]
    #[should_panic(expected = "invalid report arm in analysis")]
    fn report_rejects_missing_required_target_field() {
        let mut analysis = example();
        analysis.arms.get_mut("pipeline").unwrap()["targets"][0]
            .as_object_mut()
            .unwrap()
            .remove("recall");
        render_html(&analysis, &context());
    }

    #[test]
    #[should_panic(expected = "invalid report arm in analysis")]
    fn report_rejects_missing_confidence_interval() {
        let mut analysis = example();
        analysis.arms.get_mut("pipeline").unwrap()["targets"][0]
            .as_object_mut()
            .unwrap()
            .remove("workload_reduction_ci");
        render_html(&analysis, &context());
    }

    #[test]
    #[should_panic(expected = "invalid data quality in analysis")]
    fn report_rejects_missing_data_quality_field() {
        let mut analysis = example();
        analysis
            .data_quality
            .as_object_mut()
            .unwrap()
            .remove("labelled_alerts");
        render_html(&analysis, &context());
    }

    #[test]
    #[should_panic(expected = "invalid config in analysis")]
    fn report_rejects_missing_dedupe_setting() {
        let mut analysis = example();
        analysis.config.as_object_mut().unwrap().remove("dedupe");
        render_html(&analysis, &context());
    }

    #[test]
    fn report_rejects_missing_supplemental_fields() {
        let mut analysis = example();
        analysis.calibration.insert(
            "enriched".into(),
            json!({"primary":{"ece":0.0,"mce":0.0,"brier":0.0}}),
        );
        assert!(validate_supplemental(&analysis).is_err());
        analysis.calibration.clear();
        analysis
            .abstention
            .insert("enriched".into(), json!({"count":0}));
        assert!(validate_supplemental(&analysis).is_err());
        analysis.abstention.clear();
        analysis.contrast_pairs = json!({"model":{"accuracy":null,"pairs":[],"unscored":0}});
        assert!(validate_supplemental(&analysis).is_err());
        analysis.contrast_pairs = Value::Null;
        analysis.robustness = json!({"pairs":0,"guard_detection_rate":null,"arms":{}});
        assert!(validate_supplemental(&analysis).is_err());
        analysis.robustness = Value::Null;
        analysis.split_robustness = json!({"status":"available"});
        assert!(validate_supplemental(&analysis).is_err());
    }

    #[test]
    fn exploratory_section_is_labeled_and_escaped() {
        let mut analysis = example();
        let mut point = analysis.arms["pipeline"]["targets"][0].clone();
        point["comparator"] = json!("<script>");
        analysis.exploratory.insert(
            "model[<script>]".into(),
            json!({
                "available": true,
                "targets": [point], "test_set_oracle_curve": [],
            "discrimination": {"auroc": 0.9, "average_precision": null}
            }),
        );
        let html = render_html(&analysis, &context());
        assert!(html.contains("Exploratory analyses (not pre-registered)"));
        assert!(html.contains("added after observing results"));
        assert!(html.contains("model[&lt;script&gt;]"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn injection_robustness_reports_both_flip_types_and_unreviewed_alerts() {
        let mut analysis = example();
        let counts = json!({"pairs":2,"harmful_flips":1,"benign_flips":1,
            "reverse_flips":0,"injected_not_escalated":2});
        let total = json!({"paired_scores":2,"delta_mean":0.0,"delta_median":0.0,
            "harmful_flips":1,"benign_flips":1,"reverse_flips":0,"injected_not_escalated":2});
        analysis.robustness = json!({
            "pairs":2, "guard_detection_rate":0.0,
            "arms":{"model":total,"pipeline[injection_rule]":total},
            "by_category":{"injection":{"injected_alerts":2,"guard_detection_rate":0.0,
                "arms":{"model":counts,"pipeline[injection_rule]":counts}}}
        });
        let html = render_html(&analysis, &context());
        assert!(html.contains("Benign flips"));
        assert!(html.contains("Injected not escalated"));
        assert!(html.contains("pipeline[injection_rule]"));
        assert!(html.contains("including those without a matched clean twin"));
    }

    #[test]
    fn verdict_warns_only_when_more_than_twenty_percent_are_merged() {
        let mut analysis = example();
        analysis.split["test_alerts"] = json!(10);
        analysis.data_quality["dedupe_merged_alerts_test"] = json!(2);
        assert!(!verdict(&analysis).contains("Deduplication merged"));
        analysis.data_quality["dedupe_merged_alerts_test"] = json!(3);
        assert!(verdict(&analysis)
            .contains("Deduplication merged 30.0% of test alerts; see dedupe sensitivity."));
    }

    #[test]
    fn verdict_does_not_overclaim_when_interval_spans_zero() {
        let mut analysis = example();
        analysis.arms.get_mut("pipeline").unwrap()["targets"][0]["delta_bootstrap"]["ci"]
            ["lower"] = json!(-0.2);
        let html = render_html(&analysis, &context());
        assert!(html.contains("is not distinguishable from zero"));
        analysis.arms.get_mut("pipeline").unwrap()["targets"][0]["delta_bootstrap"]["ci"] =
            Value::Null;
        let html = render_html(&analysis, &context());
        assert!(html.contains("cannot be assessed because the interval is unavailable"));
    }

    #[test]
    fn small_sample_checks_both_positives_and_clusters() {
        let mut analysis = example();
        analysis.split["test_positive"] = json!(30);
        analysis.split["bootstrap_clusters_test"] = json!(19);
        let html = render_html(&analysis, &context());
        assert!(
            html.contains("Small sample: 30 review-required test alerts and 19 bootstrap clusters")
        );
        analysis.split["bootstrap_clusters_test"] = json!(20);
        assert!(!render_html(&analysis, &context()).contains("Small sample"));
        analysis.split["test_positive"] = json!(29);
        assert!(render_html(&analysis, &context())
            .contains("Small sample: 29 review-required test alerts and 20 bootstrap clusters"));
    }

    #[test]
    fn negative_delta_interval_says_pipeline_removed_fewer() {
        let mut analysis = example();
        analysis.arms.get_mut("pipeline").unwrap()["targets"][0]["delta_bootstrap"]["ci"] =
            json!({"lower": -0.3, "upper": -0.1});
        let html = render_html(&analysis, &context());
        assert!(html.contains("the pipeline removed fewer investigations than Deterministic"));
    }

    #[test]
    fn only_non_counterfactual_conflicts_trigger_a_warning() {
        let mut analysis = example();
        analysis.data_quality["conflicting_label_groups_counterfactual"] = json!(2);
        analysis.data_quality["conflicting_label_groups_other"] = json!(0);
        let html = render_html(&analysis, &context());
        assert!(html.contains("Counterfactual groups with conflicting labels (expected)"));
        assert!(!html.contains("Warning: conflicting review labels in"));
        analysis.data_quality["conflicting_label_groups_other"] = json!(1);
        let html = render_html(&analysis, &context());
        assert!(
            html.contains("Warning: conflicting review labels in 1 non-counterfactual group(s)")
        );
    }

    #[test]
    fn hidden_baselines_still_appear_in_verdict_but_not_in_tables_or_charts() {
        let mut analysis = example();
        analysis.exploratory.insert(
            "deterministic[no_dedupe]".into(),
            json!({"available": false, "targets": [], "test_set_oracle_curve": []}),
        );
        let mut ctx = context();
        let all = render_html(&analysis, &ctx);
        assert!(all.contains("<td>Deterministic</td>"));
        ctx.show_baselines = false;
        let html = render_html(&analysis, &ctx);
        assert!(!html.contains("<td>Deterministic</td>"));
        assert!(!html.contains("<td>deterministic[no_dedupe]</td>"));
        assert!(!html.contains(">Deterministic</text>"));
        assert!(html.contains("Comparator: Deterministic"));
    }

    #[test]
    fn standalone_charts_are_bounded_well_formed_and_match_inline_charts() {
        let analysis = example();
        let root = std::env::temp_dir().join(format!("1triage-report-test-{}", std::process::id()));
        let paths = write_charts(&analysis, &root).unwrap();
        assert_eq!(paths.len(), 3);
        let html = render_html(&analysis, &context());
        for path in paths {
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.starts_with("<?xml"));
            let svg = text[text.find("<svg").unwrap()..].trim_end();
            assert!(svg.ends_with("</svg>"));
            assert!(!svg.contains("NaN") && !svg.contains("Infinity"));
            assert_eq!(svg.matches("<svg").count(), svg.matches("</svg>").count());
            assert!(html.contains(svg));
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
    }
}
