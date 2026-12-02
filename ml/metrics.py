import os
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.metrics import (confusion_matrix, accuracy_score,
                             precision_recall_fscore_support,
                             ConfusionMatrixDisplay)
from ml.train import load_data, prepare

DATA_PATH = "data/Friday.csv"
LABEL_COL = "Label"
MODELS    = ["random_forest", "decision_tree"]

def report(name, X_test, y_test, le):
    model = joblib.load(f"ml/models/{name}.pkl")
    preds = model.predict(X_test)

    acc = accuracy_score(y_test, preds)
    p, r, f, s = precision_recall_fscore_support(y_test, preds, labels=range(len(le.classes_)), zero_division=0)
    cm = confusion_matrix(y_test, preds, labels=range(len(le.classes_)))

    print(f"\n===== {name} =====")
    print(f"Accuracy: {acc:.4f}\n")
    table = pd.DataFrame({"precision": p, "recall": r, "f1": f, "support": s}, index=le.classes_)
    print(table.round(4))
    print("\nConfusion matrix (rows = actual, columns = predicted):")
    print(pd.DataFrame(cm, index=le.classes_, columns=le.classes_))

    os.makedirs("ml/results", exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 6))
    ConfusionMatrixDisplay(cm, display_labels=le.classes_).plot(ax=ax, cmap="Blues", values_format="d")
    ax.set_title(f"{name} confusion matrix")
    fig.savefig(f"ml/results/{name}_confusion_matrix.png", dpi=150, bbox_inches="tight")
    plt.close(fig)

def run():
    df = load_data(DATA_PATH, LABEL_COL)
    X, y, le = prepare(df, LABEL_COL)
    _, X_test, _, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    for name in MODELS:
        report(name, X_test, y_test, le)

if __name__ == "__main__":
    run()
