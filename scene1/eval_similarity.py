"""Compare retrieval on the held-out Scene1 similarity pairs."""
import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import mean

from train_similarity import BASE


def retrieval_metrics(pairs, scores, documents, ks=(1, 3, 5)):
    relevant = defaultdict(set)
    for pair in pairs:
        if pair["label"] == 1:
            relevant[pair["sentence1"]].add(pair["sentence2"])
    positions = {doc: i for i, doc in enumerate(documents)}
    orderings = []
    for query, positives in relevant.items():
        i = positions[query]
        ranked = sorted((j for j in range(len(documents)) if j != i),
                        key=lambda j: (-scores[i][j], documents[j]))
        orderings.append([documents[j] in positives for j in ranked])
    if not orderings or not all(any(row) for row in orderings):
        raise ValueError("each evaluated query must have a non-self positive in the corpus")
    return {"queries": len(orderings), "documents": len(documents),
            "mrr": mean(1 / (row.index(True) + 1) for row in orderings),
            **{f"recall@{k}": mean(sum(row[:k]) / sum(row) for row in orderings) for k in ks}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pairs", required=True, type=Path)
    p.add_argument("--encoder", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--device", default="cuda")
    args = p.parse_args()

    from sentence_transformers import SentenceTransformer

    pairs = [json.loads(line) for line in args.pairs.read_text().splitlines() if line.strip()]
    documents = sorted({row[key] for row in pairs for key in ("sentence1", "sentence2")})
    results = {}
    for name, path in (("untuned", BASE), ("scene1", str(args.encoder))):
        model = SentenceTransformer(path, device=args.device)
        model.max_seq_length = 512
        embeddings = model.encode(documents, normalize_embeddings=True, convert_to_numpy=True)
        results[name] = retrieval_metrics(pairs, (embeddings @ embeddings.T).tolist(), documents)
        del model
    args.out.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
