import streamlit as st
import pandas as pd
from rule_engine import DEFAULT_RULES, run_rules
from evaluation import evaluate_labeled_set, load_labeled_set

st.set_page_config(page_title="Phishing Screener · Update 2", page_icon="🛡️", layout="wide")
st.title("🛡️ Email & Message Phishing Pattern Screener")
st.caption("Update 2 · Plug-in rule engine · URL obfuscation · Unicode look-alikes · Evaluation")

with st.sidebar:
    st.header("Rule plug-ins")
    st.caption("Switch individual rules on or off. Each rule has its own weight.")
    rule_settings = {}
    for rule in DEFAULT_RULES:
        enabled = st.checkbox(f"{rule.rule_id} · {rule.name}", value=rule.enabled, key=f"enabled_{rule.rule_id}")
        weight = st.number_input(f"{rule.rule_id} weight", min_value=0, max_value=100, value=int(rule.weight), step=1, key=f"weight_{rule.rule_id}")
        rule_settings[rule.rule_id] = (enabled, int(weight))
    st.divider()
    trusted_text = st.text_area("Trusted domains (one per line)", value="google.com\nmicrosoft.com\namazon.com\npaypal.com\napple.com\ncollege.edu", height=130)
    trusted_domains = [x.strip().lower() for x in trusted_text.splitlines() if x.strip()]

# Apply UI switches/weights to fresh rule instances.
active_rules = []
for original in DEFAULT_RULES:
    enabled, weight = rule_settings[original.rule_id]
    clone = type(original)()
    clone.enabled = enabled
    clone.weight = weight
    active_rules.append(clone)

tab_scan, tab_eval, tab_about = st.tabs(["Message scanner", "Threshold & false-positive evaluation", "Rule engine details"])

with tab_scan:
    st.write("Upload a CSV or paste a single message. CSV needs a `message` column and optional `sender` column.")
    uploaded = st.file_uploader("Upload messages CSV", type=["csv"])
    pasted = st.text_area("Or paste one message here", height=130, placeholder="From: billing@example.com\nUrgent payment required today...")
    pasted_sender = st.text_input("Sender email for pasted message", placeholder="name@example.com")
    scan_items = []
    if uploaded:
        try:
            df = pd.read_csv(uploaded).fillna("")
            message_col = next((c for c in df.columns if c.lower() in {"message", "text", "body", "content"}), None)
            sender_col = next((c for c in df.columns if c.lower() in {"sender", "from", "email"}), None)
            if not message_col:
                st.error("CSV must include a message/text/body/content column.")
            else:
                scan_items = [{"message": str(row[message_col]), "sender": str(row[sender_col]) if sender_col else ""} for _, row in df.iterrows()]
        except Exception as e:
            st.error(f"Could not read CSV: {e}")
    elif pasted.strip():
        scan_items = [{"message": pasted, "sender": pasted_sender}]

    if scan_items and st.button("Scan messages", type="primary"):
        results = [run_rules(x["message"], x["sender"], trusted_domains, active_rules) for x in scan_items]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Scanned", len(results))
        c2.metric("High risk", sum(x["risk"] == "High" for x in results))
        c3.metric("Medium risk", sum(x["risk"] == "Medium" for x in results))
        c4.metric("Low risk", sum(x["risk"] == "Low" for x in results))

        summary = pd.DataFrame([{
            "Message": i+1, "Sender": r["sender"], "Score": r["score"],
            "Risk": r["risk"], "URLs": len(r["urls"]), "Explainable score": r["explanation"]
        } for i, r in enumerate(results)])
        st.subheader("Screening summary")
        st.dataframe(summary, use_container_width=True, hide_index=True)

        for i, result in enumerate(results, 1):
            with st.expander(f"Message {i} · {result['risk']} · {result['score']}/100"):
                st.write("**Sender domain:**", result["sender_domain"])
                st.write("**Message:**", result["message"])
                st.write("**Score breakdown:**", result["explanation"])
                st.markdown("**URL normalization and domains**")
                if result["url_details"]:
                    st.dataframe(pd.DataFrame(result["url_details"]), use_container_width=True, hide_index=True)
                else:
                    st.write("No URLs extracted.")
                st.markdown("**Rules and evidence**")
                for rule in result["rules"]:
                    status = "FIRED" if rule.fired else "not fired"
                    st.write(f"**{rule.rule_id} · {rule.rule_name}** — {status} · weight {rule.weight}")
                    if rule.fired:
                        st.write(rule.explanation)
                        for evidence in rule.evidence:
                            st.write(f"- {evidence}")
        report_rows = []
        for i, result in enumerate(results, 1):
            for rule in result["rules"]:
                report_rows.append({
                    "Message ID": i, "Sender": result["sender"], "Score": result["score"],
                    "Risk": result["risk"], "Rule ID": rule.rule_id, "Rule": rule.rule_name,
                    "Fired": rule.fired, "Weight": rule.weight,
                    "Evidence": " | ".join(rule.evidence)
                })
        report = pd.DataFrame(report_rows)
        st.download_button("Download rule-by-rule report CSV", report.to_csv(index=False).encode("utf-8-sig"),
                           "phishing_rule_report_update2.csv", "text/csv")

with tab_eval:
    st.subheader("Hand-labeled evaluation set")
    st.write("The bundled dataset contains 36 synthetic messages with labels: 1 = phishing, 0 = legitimate. It is intended for demonstration, not as a production benchmark.")
    labeled = load_labeled_set()
    st.dataframe(labeled, use_container_width=True, hide_index=True)
    eval_results = evaluate_labeled_set(labeled, trusted_domains, active_rules)
    st.subheader("Threshold sweep — ROC-style table")
    st.caption("At each threshold: predicted phishing if score ≥ threshold. TPR = recall; FPR = false-positive rate.")
    st.dataframe(eval_results["threshold_table"], use_container_width=True, hide_index=True)
    st.subheader("False-positive analysis")
    st.metric("False positives at threshold 30", eval_results["fp_count"])
    if eval_results["false_positives"]:
        st.dataframe(pd.DataFrame(eval_results["false_positives"]), use_container_width=True, hide_index=True)
    else:
        st.success("No false positives at threshold 30 on this bundled hand-labeled set.")
    st.download_button("Download threshold sweep CSV", eval_results["threshold_table"].to_csv(index=False).encode("utf-8-sig"),
                       "threshold_sweep.csv", "text/csv")
    st.download_button("Download false-positive analysis CSV",
                       pd.DataFrame(eval_results["false_positives"]).to_csv(index=False).encode("utf-8-sig"),
                       "false_positive_analysis.csv", "text/csv")

with tab_about:
    st.subheader("How the plug-in rule engine works")
    st.write("Each detector is a separate Python class implementing `evaluate(context)`. It returns a RuleResult with a rule ID, fired status, configurable weight, evidence, and explanation.")
    st.code("class MyCustomRule(BaseRule):\n    rule_id = 'R99'\n    name = 'My custom rule'\n    weight = 10\n    enabled = True\n\n    def evaluate(self, context):\n        # inspect context['message'] / context['url_records']\n        return RuleResult(self.rule_id, self.name, False, self.weight, [], '')", language="python")
    st.warning("Unicode confusable detection uses a transparent, limited mapping of common look-alike characters. For production use, replace it with a maintained Unicode confusables dataset and proper public-suffix parsing.")
