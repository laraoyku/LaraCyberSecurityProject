SEPARATOR = "=" * 70
THIN_SEP = "-" * 70


def print_banner():
    print(SEPARATOR)
    print(" LARA CYBER SECURITY PROJECT | Phishing Email Detection System")
    print(SEPARATOR)


def print_analysis_result(raw_text, label, confidence, features):
    verdict = "PHISHING" if label == 1 else "LEGITIMATE"
    confidence_pct = round(confidence * 100, 1)

    print(SEPARATOR)
    print(" ANALYSIS RESULT")
    print(THIN_SEP)
    print(f" Verdict     : {verdict}")
    print(f" Confidence  : {confidence_pct}%")
    print(f" Risk Level  : {_risk_level(label, confidence)}")
    print(THIN_SEP)
    print(" Detected Indicators:")
    _print_indicators(features)
    print(THIN_SEP)
    snippet = raw_text[:150].replace("\n", " ")
    print(f" Text Preview: {snippet}...")
    print(SEPARATOR)


def _risk_level(label, confidence):
    if label == 0:
        if confidence >= 0.85:
            return "LOW (High confidence legitimate)"
        return "LOW-MEDIUM (Possibly legitimate)"
    if confidence >= 0.85:
        return "HIGH (Strong phishing indicators)"
    if confidence >= 0.65:
        return "MEDIUM-HIGH (Likely phishing)"
    return "MEDIUM (Suspicious - manual review recommended)"


def _print_indicators(features):
    indicator_map = {
        "url_count": ("URLs found", lambda v: str(v)),
        "has_ip_url": ("IP-based URL detected", lambda v: "YES" if v else "No"),
        "has_http_only_url": ("Unencrypted HTTP link", lambda v: "YES" if v else "No"),
        "has_suspicious_tld": ("Suspicious domain TLD", lambda v: "YES" if v else "No"),
        "urgency_phrases": ("Urgency phrases", lambda v: str(v)),
        "phishing_phrases": ("Phishing keyword matches", lambda v: str(v)),
        "money_phrases": ("Money/prize phrases", lambda v: str(v)),
        "has_generic_greeting": ("Generic greeting", lambda v: "YES" if v else "No"),
        "exclamation_marks": ("Exclamation marks", lambda v: str(v)),
        "caps_ratio": ("Capital letter ratio", lambda v: f"{round(v * 100, 1)}%"),
    }

    for key, (label, formatter) in indicator_map.items():
        value = features.get(key)
        if value is None:
            continue
        flag = "[!]" if _is_suspicious(key, value) else "   "
        print(f"   {flag} {label:<30}: {formatter(value)}")


def _is_suspicious(key, value):
    thresholds = {
        "has_ip_url": lambda v: bool(v),
        "has_http_only_url": lambda v: bool(v),
        "has_suspicious_tld": lambda v: bool(v),
        "urgency_phrases": lambda v: v >= 2,
        "phishing_phrases": lambda v: v >= 2,
        "money_phrases": lambda v: v >= 1,
        "has_generic_greeting": lambda v: bool(v),
        "exclamation_marks": lambda v: v >= 3,
        "caps_ratio": lambda v: v > 0.25,
    }
    check = thresholds.get(key)
    return check(value) if check else False


def print_training_metrics(metrics):
    print(SEPARATOR)
    print(" MODEL TRAINING COMPLETE")
    print(THIN_SEP)
    print(f" Accuracy  : {round(metrics['accuracy'] * 100, 2)}%")
    print(f" Precision : {round(metrics['precision'] * 100, 2)}%")
    print(f" Recall    : {round(metrics['recall'] * 100, 2)}%")
    print(f" F1 Score  : {round(metrics['f1_score'] * 100, 2)}%")
    print(f" CV Acc.   : {round(metrics['cross_validation_accuracy'] * 100, 2)}% (+/- {round(metrics['cross_validation_std'] * 100, 2)}%)")
    print(THIN_SEP)
    print(" Confusion Matrix (rows=Actual, cols=Predicted):")
    cm = metrics["confusion_matrix"]
    print("              Predicted Legit  Predicted Phish")
    print(f"  Actual Legit      {cm[0][0]:<10}    {cm[0][1]}")
    print(f"  Actual Phish      {cm[1][0]:<10}    {cm[1][1]}")
    print(THIN_SEP)
    print(metrics["classification_report"])
    print(SEPARATOR)


def print_statistics(stats):
    print(SEPARATOR)
    print(" DETECTION STATISTICS")
    print(THIN_SEP)
    print(f" Total emails analyzed    : {stats['total_analyzed']}")
    print(f" Phishing detected        : {stats['phishing_detected']}")
    print(f" Legitimate emails        : {stats['legitimate_detected']}")
    print(f" Phishing rate            : {stats['phishing_rate']}%")
    print(f" Avg confidence phishing  : {round(stats['avg_confidence_phishing'] * 100, 1)}%")
    print(f" Avg confidence legitimate: {round(stats['avg_confidence_legit'] * 100, 1)}%")

    if stats["recent_phishing"]:
        print(THIN_SEP)
        print(" Recent Phishing Detections:")
        for i, (snippet, conf, detected_at, indicators) in enumerate(stats["recent_phishing"], 1):
            print(f"  {i}. [{detected_at}] Confidence: {round(conf * 100, 1)}%")
            print(f"     Indicators: {indicators}")
            print(f"     Preview: {snippet[:80]}...")
    print(SEPARATOR)


def print_history(results):
    print(SEPARATOR)
    print(" ANALYSIS HISTORY")
    print(THIN_SEP)
    if not results:
        print(" No analysis history found.")
    for row_id, snippet, is_phishing, confidence, analyzed_at in results:
        verdict = "PHISHING   " if is_phishing else "LEGITIMATE "
        conf_str = f"{round(confidence * 100, 1)}%"
        print(f" [{row_id:>4}] {analyzed_at} | {verdict} | Conf: {conf_str:<7} | {snippet[:50]}...")
    print(SEPARATOR)
