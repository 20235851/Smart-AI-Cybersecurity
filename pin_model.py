import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib

ROOT = Path(__file__).parent
DATA = ROOT / "dataset" / "pin_security_dataset.csv"
MODEL_DIR = ROOT / "models"
MODEL_DIR.mkdir(exist_ok=True)
FEATURES = ["pin_length","unique_digits","repeated_digits","ascending_pattern",
            "descending_pattern","repeated_pair","same_first_last","digit_sum_bucket"]

def train_and_evaluate():
    df = pd.read_csv(DATA)
    X, y = df[FEATURES], df["pattern_class"]
    Xtr, Xte, ytr, yte = train_test_split(X,y,test_size=.20,random_state=42,stratify=y)
    model = RandomForestClassifier(n_estimators=150,max_depth=10,random_state=42,class_weight="balanced")
    model.fit(Xtr,ytr)
    pred = model.predict(Xte)
    joblib.dump(model, MODEL_DIR/"pattern_classifier.joblib")
    return {"rows":len(df),"train_rows":len(Xtr),"test_rows":len(Xte),
            "accuracy":round(accuracy_score(yte,pred),4),
            "report":classification_report(yte,pred,output_dict=True,zero_division=0),
            "matrix":confusion_matrix(yte,pred,labels=model.classes_).tolist(),
            "classes":list(model.classes_)}

if __name__ == "__main__":
    r=train_and_evaluate()
    print("Dataset:",r["rows"],"Train:",r["train_rows"],"Test:",r["test_rows"])
    print("Accuracy:",r["accuracy"])
    print("Classes:",r["classes"])
    print("Confusion matrix:",r["matrix"])
