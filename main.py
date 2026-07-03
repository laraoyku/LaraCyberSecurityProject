import argparse
import os
import sys

from model import PhishingDetector
from database import init_db, save_result, get_statistics, get_recent_results
from reporter import (
    print_banner,
    print_analysis_result,
    print_training_metrics,
    print_statistics,
    print_history,
)
from visualizer import save_confusion_matrix, save_metrics_chart


def cmd_train(args):
    from data.training_data import get_training_data

    print_banner()
    print(" Loading training data...")

    data = get_training_data()
    texts = [item[0] for item in data]
    labels = [item[1] for item in data]

    print(f" Training samples : {len(texts)} ({sum(labels)} phishing, {len(labels) - sum(labels)} legitimate)")
    print(" Training model...")

    detector = PhishingDetector()
    metrics = detector.train(texts, labels)
    detector.save()

    print(" Model saved to models/phishing_detector.pkl")
    print_training_metrics(metrics)

    if args.plots:
        cm_path = save_confusion_matrix(metrics)
        metrics_path = save_metrics_chart(metrics)
        print(f" Saved confusion matrix to: {cm_path}")
        print(f" Saved metrics chart to   : {metrics_path}")


def cmd_analyze(args):
    if not PhishingDetector.model_exists():
        print("[ERROR] No trained model found. Run: python main.py train")
        sys.exit(1)

    raw_text = _load_input(args)
    if not raw_text:
        print("[ERROR] No email text provided. Use --file or --text.")
        sys.exit(1)

    print_banner()
    print(" Loading model and analyzing email...\n")

    detector = PhishingDetector()
    detector.load()

    label, confidence, features = detector.predict(raw_text)
    save_result(raw_text, label, confidence, features)

    print_analysis_result(raw_text, label, confidence, features)


def _load_input(args):
    if args.file:
        path = args.file
        if not os.path.isfile(path):
            print(f"[ERROR] File not found: {path}")
            sys.exit(1)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    if args.text:
        return args.text.strip()
    return None


def cmd_report(args):
    print_banner()
    stats = get_statistics()
    print_statistics(stats)


def cmd_history(args):
    limit = args.limit if args.limit else 20
    print_banner()
    results = get_recent_results(limit)
    print_history(results)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Lara Cyber Security Project | Phishing Email Detection System",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="command")
    subparsers.required = True

    train_parser = subparsers.add_parser("train", help="Train the detection model")
    train_parser.add_argument("--plots", action="store_true", help="Save confusion matrix and metrics charts")
    train_parser.set_defaults(func=cmd_train)

    analyze_parser = subparsers.add_parser("analyze", help="Analyze an email for phishing")
    analyze_input = analyze_parser.add_mutually_exclusive_group(required=True)
    analyze_input.add_argument("--file", "-f", metavar="PATH", help="Path to email text file")
    analyze_input.add_argument("--text", "-t", metavar="TEXT", help="Email text as a string")
    analyze_parser.set_defaults(func=cmd_analyze)

    report_parser = subparsers.add_parser("report", help="Show detection statistics")
    report_parser.set_defaults(func=cmd_report)

    history_parser = subparsers.add_parser("history", help="Show recent analysis results")
    history_parser.add_argument("--limit", "-n", type=int, default=20, metavar="N", help="Number of records to show")
    history_parser.set_defaults(func=cmd_history)

    return parser


def main():
    init_db()
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
