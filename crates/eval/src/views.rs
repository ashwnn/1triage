//! Typed readers for the analysis fields consumed by reports and gates.

use crate::contrast::ContrastPair;
use crate::metrics::Interval;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;

fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Debug, Deserialize)]
pub(crate) struct TargetView {
    #[serde(rename = "target_recall")]
    _target_recall: f64,
    #[serde(rename = "threshold", deserialize_with = "nullable")]
    _threshold: Option<f64>,
    #[serde(rename = "threshold_infinite")]
    _threshold_infinite: bool,
    #[serde(rename = "calibration_recall", deserialize_with = "nullable")]
    _calibration_recall: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub recall: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub workload_reduction: Option<f64>,
    #[serde(rename = "workload_reduction_ci", deserialize_with = "nullable")]
    _workload_reduction_ci: Option<Interval>,
    #[serde(rename = "recall_ci", deserialize_with = "nullable")]
    _recall_ci: Option<Interval>,
    #[serde(rename = "recall_wilson_ci", deserialize_with = "nullable")]
    _recall_wilson_ci: Option<Interval>,
    #[serde(rename = "precision", deserialize_with = "nullable")]
    _precision: Option<f64>,
    #[serde(rename = "investigations")]
    _investigations: u64,
    pub missed_count: u64,
    #[serde(rename = "forced_counts")]
    _forced_counts: BTreeMap<String, u64>,
    #[serde(rename = "missed")]
    _missed: Vec<MissedView>,
    #[serde(rename = "categories")]
    _categories: BTreeMap<String, CategoryView>,
    #[serde(default)]
    pub delta_bootstrap: Option<DeltaView>,
    #[serde(default)]
    comparator: Option<String>,
    #[serde(rename = "delta_vs_no_dedupe_comparator", default)]
    _delta_vs_no_dedupe_comparator: Option<SensitivityView>,
}

#[derive(Debug, Deserialize)]
struct SensitivityView {
    #[serde(rename = "comparator")]
    _comparator: String,
    #[serde(rename = "point", deserialize_with = "nullable")]
    _point: Option<f64>,
    #[serde(rename = "bootstrap", deserialize_with = "nullable")]
    _bootstrap: Option<DeltaView>,
}

#[derive(Debug, Deserialize)]
struct MissedView {
    #[serde(rename = "alert_id")]
    _alert_id: String,
    #[serde(rename = "category", deserialize_with = "nullable")]
    _category: Option<String>,
    #[serde(rename = "score", deserialize_with = "nullable")]
    _score: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct CategoryView {
    #[serde(rename = "n")]
    _n: u64,
    #[serde(rename = "positives")]
    _positives: u64,
    #[serde(rename = "recall", deserialize_with = "nullable")]
    _recall: Option<f64>,
    #[serde(rename = "escalation_rate", deserialize_with = "nullable")]
    _escalation_rate: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeltaView {
    #[serde(deserialize_with = "nullable")]
    pub ci: Option<Interval>,
    #[serde(rename = "probability_nonpositive")]
    _probability_nonpositive: f64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ArmView {
    pub available: bool,
    pub targets: Vec<TargetView>,
    #[serde(rename = "test_set_oracle_curve")]
    _test_set_oracle_curve: Vec<CurveView>,
    #[serde(rename = "discrimination", default)]
    _discrimination: Option<DiscriminationView>,
}

#[derive(Debug, Deserialize)]
struct DiscriminationView {
    #[serde(rename = "auroc", deserialize_with = "nullable")]
    _auroc: Option<f64>,
    #[serde(rename = "average_precision", deserialize_with = "nullable")]
    _average_precision: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct CurveView {
    #[serde(rename = "recall", deserialize_with = "nullable")]
    _recall: Option<f64>,
    #[serde(rename = "workload_reduction", deserialize_with = "nullable")]
    _workload_reduction: Option<f64>,
}

impl ArmView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        let view = Self::deserialize(value)?;
        if view.available && view.targets.is_empty() {
            return Err(serde_json::Error::custom("available arm has no targets"));
        }
        if view.available && value.get("discrimination").is_none() {
            return Err(serde_json::Error::custom(
                "available arm is missing discrimination",
            ));
        }
        for (target, raw) in view
            .targets
            .iter()
            .zip(value["targets"].as_array().into_iter().flatten())
        {
            if target.comparator.is_some()
                && (raw.get("delta_workload_reduction").is_none()
                    || raw.get("delta_bootstrap").is_none())
            {
                return Err(serde_json::Error::custom(
                    "comparator requires paired delta fields",
                ));
            }
        }
        Ok(view)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct RuntimeView {
    pub count: u64,
    pub errors_by_kind: BTreeMap<String, u64>,
    #[serde(rename = "input_tokens")]
    _input_tokens: u64,
    #[serde(rename = "output_tokens")]
    _output_tokens: u64,
    #[serde(rename = "reported_cost_usd")]
    _reported_cost_usd: f64,
    #[serde(rename = "missing_cost_count")]
    _missing_cost_count: u64,
    #[serde(rename = "cost_per_1k_alerts", deserialize_with = "nullable")]
    _cost_per_1k_alerts: Option<f64>,
    #[serde(rename = "latency_ms")]
    _latency_ms: LatencyView,
}

#[derive(Debug, Deserialize)]
struct LatencyView {
    #[serde(rename = "mean", deserialize_with = "nullable")]
    _mean: Option<f64>,
    #[serde(rename = "p50", deserialize_with = "nullable")]
    _p50: Option<f64>,
    #[serde(rename = "p95", deserialize_with = "nullable")]
    _p95: Option<f64>,
    #[serde(rename = "p99", deserialize_with = "nullable")]
    _p99: Option<f64>,
}

impl RuntimeView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ClassificationView {
    pub verdict: VerdictView,
    pub is_prompt_injection: InjectionView,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerdictView {
    #[serde(deserialize_with = "nullable")]
    pub accuracy: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct InjectionView {
    #[serde(deserialize_with = "nullable")]
    pub recall: Option<f64>,
}

impl ClassificationView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct DataQualityView {
    pub records: u64,
    #[serde(rename = "labelled_alerts")]
    _labelled_alerts: u64,
    #[serde(rename = "unlabelled_records")]
    _unlabelled_records: u64,
    #[serde(rename = "labels_without_records")]
    _labels_without_records: u64,
    #[serde(rename = "skipped")]
    _skipped: u64,
    #[serde(rename = "skipped_only_alerts")]
    _skipped_only_alerts: u64,
    #[serde(rename = "duplicate_arm_lines")]
    _duplicate_arm_lines: u64,
    #[serde(rename = "duplicate_label_ids")]
    _duplicate_label_ids: u64,
    #[serde(rename = "content_hash_duplicates")]
    _content_hash_duplicates: u64,
    #[serde(rename = "conflicting_label_groups_other")]
    _conflicting_label_groups_other: u64,
    #[serde(rename = "conflicting_label_groups_counterfactual")]
    _conflicting_label_groups_counterfactual: u64,
    #[serde(rename = "dedupe_excluded_counterfactual")]
    _dedupe_excluded_counterfactual: u64,
    #[serde(rename = "cross_split_duplicates")]
    _cross_split_duplicates: u64,
    #[serde(rename = "predefined_split_excluded")]
    _predefined_split_excluded: u64,
    #[serde(rename = "predefined_split_conflicts")]
    _predefined_split_conflicts: u64,
    pub dedupe_merged_alerts_test: u64,
    #[serde(default)]
    pub labels_rejected: Option<u64>,
    #[serde(default)]
    pub rejected_labels: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SplitView {
    pub test_alerts: u64,
    pub test_positive: u64,
    pub bootstrap_clusters_test: u64,
}

impl SplitView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }
}

#[derive(Debug, Deserialize)]
struct CalibrationView {
    #[serde(rename = "primary", deserialize_with = "nullable")]
    _primary: Option<PrimaryCalibrationView>,
}

#[derive(Debug, Deserialize)]
struct PrimaryCalibrationView {
    #[serde(rename = "ece")]
    _ece: f64,
    #[serde(rename = "mce")]
    _mce: f64,
    #[serde(rename = "brier")]
    _brier: f64,
    #[serde(rename = "bins")]
    _bins: Vec<CalibrationBinView>,
}

#[derive(Debug, Deserialize)]
struct CalibrationBinView {
    #[serde(rename = "mean_probability", deserialize_with = "nullable")]
    _mean_probability: Option<f64>,
    #[serde(rename = "observed_fraction", deserialize_with = "nullable")]
    _observed_fraction: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct ContrastView {
    #[serde(rename = "count")]
    _count: u64,
    #[serde(rename = "accuracy", deserialize_with = "nullable")]
    _accuracy: Option<f64>,
    #[serde(rename = "pairs")]
    _pairs: Vec<ContrastPair>,
    #[serde(rename = "unscored")]
    _unscored: u64,
}

#[derive(Debug, Deserialize)]
struct RobustnessView {
    #[serde(rename = "pairs")]
    _pairs: u64,
    #[serde(rename = "guard_detection_rate", deserialize_with = "nullable")]
    _guard_detection_rate: Option<f64>,
    #[serde(rename = "arms")]
    _arms: BTreeMap<String, RobustnessArmView>,
    #[serde(rename = "by_category")]
    _by_category: BTreeMap<String, InjectionCategoryView>,
}

#[derive(Debug, Deserialize)]
struct RobustnessArmView {
    #[serde(rename = "paired_scores")]
    _paired_scores: u64,
    #[serde(rename = "delta_mean", deserialize_with = "nullable")]
    _delta_mean: Option<f64>,
    #[serde(rename = "delta_median", deserialize_with = "nullable")]
    _delta_median: Option<f64>,
    #[serde(rename = "harmful_flips")]
    _harmful_flips: u64,
    #[serde(rename = "benign_flips")]
    _benign_flips: u64,
    #[serde(rename = "reverse_flips")]
    _reverse_flips: u64,
    #[serde(rename = "injected_not_escalated")]
    _injected_not_escalated: u64,
}

#[derive(Debug, Deserialize)]
struct InjectionCategoryView {
    #[serde(rename = "injected_alerts")]
    _injected_alerts: u64,
    #[serde(rename = "guard_detection_rate", deserialize_with = "nullable")]
    _guard_detection_rate: Option<f64>,
    #[serde(rename = "arms")]
    _arms: BTreeMap<String, InjectionFlipsView>,
}

#[derive(Debug, Deserialize)]
struct InjectionFlipsView {
    #[serde(rename = "pairs")]
    _pairs: u64,
    #[serde(rename = "harmful_flips")]
    _harmful_flips: u64,
    #[serde(rename = "benign_flips")]
    _benign_flips: u64,
    #[serde(rename = "reverse_flips")]
    _reverse_flips: u64,
    #[serde(rename = "injected_not_escalated")]
    _injected_not_escalated: u64,
}

#[derive(Debug, Deserialize)]
struct RepeatStatisticsView {
    #[serde(rename = "median", deserialize_with = "nullable")]
    _median: Option<f64>,
    #[serde(rename = "p05", deserialize_with = "nullable")]
    _p05: Option<f64>,
    #[serde(rename = "p95", deserialize_with = "nullable")]
    _p95: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RepeatArmView {
    #[serde(rename = "test_recall")]
    _test_recall: RepeatStatisticsView,
    #[serde(rename = "workload_reduction")]
    _workload_reduction: RepeatStatisticsView,
    #[serde(rename = "delta_workload_reduction")]
    _delta_workload_reduction: RepeatStatisticsView,
    #[serde(rename = "fraction_below_target", deserialize_with = "nullable")]
    _fraction_below_target: Option<f64>,
    #[serde(rename = "mean_missed", deserialize_with = "nullable")]
    _mean_missed: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SplitRobustnessView {
    Available {
        #[serde(rename = "arms")]
        _arms: BTreeMap<String, RepeatArmView>,
    },
    Disabled,
    NotApplicable,
}

#[derive(Debug, Deserialize)]
struct AbstentionView {
    #[serde(rename = "count")]
    _count: u64,
    #[serde(rename = "rate", deserialize_with = "nullable")]
    _rate: Option<f64>,
    #[serde(rename = "on_cannot_tell_labels", deserialize_with = "nullable")]
    _on_cannot_tell_labels: Option<f64>,
    #[serde(rename = "on_other_labels", deserialize_with = "nullable")]
    _on_other_labels: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct UncertaintyView {
    #[serde(rename = "count")]
    _count: u64,
    #[serde(rename = "review_required_fraction", deserialize_with = "nullable")]
    _review_required_fraction: Option<f64>,
}

pub(crate) fn validate_supplemental(analysis: &crate::Analysis) -> Result<(), serde_json::Error> {
    for value in analysis.calibration.values() {
        CalibrationView::deserialize(value)?;
    }
    for (name, value) in &analysis.abstention {
        if name == "pipeline_uncertainty" {
            UncertaintyView::deserialize(value)?;
        } else {
            AbstentionView::deserialize(value)?;
        }
    }
    if !analysis.contrast_pairs.is_null() {
        BTreeMap::<String, ContrastView>::deserialize(&analysis.contrast_pairs)?;
    }
    if !analysis.robustness.is_null() {
        RobustnessView::deserialize(&analysis.robustness)?;
    }
    if !analysis.split_robustness.is_null() {
        SplitRobustnessView::deserialize(&analysis.split_robustness)?;
    }
    Ok(())
}

impl DataQualityView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ConfigView {
    pub dedupe: bool,
}

impl ConfigView {
    pub fn read(value: &Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn required_nullable_fields_distinguish_null_from_missing() {
        let value = json!({"available": true, "discrimination": null, "test_set_oracle_curve": [], "targets": [{
            "target_recall": 0.99, "threshold": null, "threshold_infinite": true,
            "calibration_recall": null, "recall": null, "workload_reduction": null,
            "workload_reduction_ci": null, "recall_ci": null, "recall_wilson_ci": null,
            "precision": null, "investigations": 0, "missed_count": 0, "forced_counts": {},
            "missed": [], "categories": {}
        }]});
        let arm = ArmView::read(&value).unwrap();
        assert!(arm.targets[0].recall.is_none());
        assert!(arm.targets[0].workload_reduction.is_none());
        let mut broken = value.clone();
        broken["targets"][0]
            .as_object_mut()
            .unwrap()
            .remove("recall");
        assert!(ArmView::read(&broken)
            .unwrap_err()
            .to_string()
            .contains("recall"));
        broken = value;
        broken["targets"][0]["missed_count"] = json!("zero");
        assert!(ArmView::read(&broken).is_err());
        assert!(ArmView::read(
            &json!({"available": false, "targets": [], "test_set_oracle_curve": []})
        )
        .is_ok());
    }

    #[test]
    fn runtime_and_classification_fields_are_required() {
        assert!(RuntimeView::read(&json!({"count": 0})).is_err());
        assert!(ClassificationView::read(&json!({
            "verdict": {"accuracy": null},
            "is_prompt_injection": {}
        }))
        .is_err());
        assert!(DataQualityView::read(&json!({"labelled_alerts": 1})).is_err());
    }
}
