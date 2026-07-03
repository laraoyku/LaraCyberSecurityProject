import os
import matplotlib.pyplot as plt


def save_confusion_matrix(metrics, output_path="outputs/confusion_matrix.png"):
    """Save a simple confusion matrix chart for the report/demo."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    cm = metrics["confusion_matrix"]

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cm)
    ax.set_title("Confusion Matrix")
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("Actual Label")
    ax.set_xticks([0, 1], labels=["Legitimate", "Phishing"])
    ax.set_yticks([0, 1], labels=["Legitimate", "Phishing"])

    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i][j]), ha="center", va="center")

    fig.tight_layout()
    fig.savefig(output_path)
    plt.close(fig)
    return output_path


def save_metrics_chart(metrics, output_path="outputs/model_metrics.png"):
    """Save accuracy, precision, recall, and F1 score as a simple bar chart."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    names = ["Accuracy", "Precision", "Recall", "F1"]
    values = [
        metrics["accuracy"],
        metrics["precision"],
        metrics["recall"],
        metrics["f1_score"],
    ]

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(names, values)
    ax.set_ylim(0, 1)
    ax.set_title("Model Performance Metrics")
    ax.set_ylabel("Score")

    for i, value in enumerate(values):
        ax.text(i, value + 0.02, f"{value:.2f}", ha="center")

    fig.tight_layout()
    fig.savefig(output_path)
    plt.close(fig)
    return output_path
