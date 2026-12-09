import streamlit as st
import pandas as pd
from phishing_detector import detect_phishing, read_messages

st.set_page_config(page_title="Phishing Pattern Screener", page_icon="🛡️", layout="wide")

st.title("🛡️ Email & Message Phishing Pattern Screener")
st.caption("Update 1 · Context-aware rules and sender-to-each-URL domain comparison")
st.info(
    "Rule-based screening only. Every finding shows its rule ID and points. "
    "A flagged indicator is not proof that a message is malicious."
)

with st.sidebar:
    st.header("Detection rules")
    st.markdown("""
    - **R01:** Missing sender address (+15)
    - **R02:** Contextual payment/account demand (+30)
    - **R03:** Sender domain compared with each URL domain (+20 per mismatch)
    - **R04:** URL shortener (+15)
    - **R05:** IP-based URL (+25)
    - **R06:** Punycode domain (+15)
    - **R07:** More than three URLs (+10)
    """)
    st.caption("Risk bands: Low 0–24 · Medium 25–59 · High 60–100")

uploaded = st.file_uploader("Upload messages (.txt or .csv)", type=["txt", "csv"])

if uploaded:
    try:
        messages = read_messages(uploaded)
        if not messages:
            st.warning("No messages were found in this file.")
        else:
            results = [detect_phishing(x["message"], x.get("sender", "")) for x in messages]
            high = sum(x["risk_level"] == "High" for x in results)
            medium = sum(x["risk_level"] == "Medium" for x in results)
            low = sum(x["risk_level"] == "Low" for x in results)

            a, b, c, d = st.columns(4)
            a.metric("Messages scanned", len(results))
            b.metric("High risk", high)
            c.metric("Medium risk", medium)
            d.metric("Low risk", low)

            st.subheader("Message summary")
            summary = pd.DataFrame([{
                "Message": i + 1,
                "Sender": r["sender"],
                "Sender domain": r["sender_domain"],
                "Risk score": r["risk_score"],
                "Risk level": r["risk_level"],
                "URLs found": r["url_count"],
            } for i, r in enumerate(results)])
            st.dataframe(summary, use_container_width=True, hide_index=True)

            st.subheader("Rule-by-rule findings")
            detail_rows = []
            for i, result in enumerate(results, start=1):
                with st.expander(
                    f"Message {i} · {result['risk_level']} risk · {result['risk_score']}/100"
                ):
                    st.write("**Sender:**", result["sender"])
                    st.write("**Sender domain:**", result["sender_domain"])
                    st.write("**Message:**", result["message"])
                    st.write("**Extracted email addresses:**", result["extracted_emails"])
                    st.write("**Extracted URLs:**", result["extracted_urls"])
                    st.markdown("**Rules that fired:**")
                    for reason in result["reasons"]:
                        st.write(
                            f"- **{reason['rule']}** · {reason['risk']} · "
                            f"+{reason['points']} points — {reason['indicator']}"
                        )
                        detail_rows.append({
                            "Message ID": i,
                            "Sender": result["sender"],
                            "Sender domain": result["sender_domain"],
                            "Risk score": result["risk_score"],
                            "Overall risk": result["risk_level"],
                            "Rule ID": reason["rule"],
                            "Reason": reason["indicator"],
                            "Indicator risk": reason["risk"],
                            "Points": reason["points"],
                        })

            st.subheader("Detailed report")
            report = pd.DataFrame(detail_rows)
            st.dataframe(report, use_container_width=True, hide_index=True)
            st.download_button(
                "⬇️ Download detailed CSV report",
                report.to_csv(index=False).encode("utf-8-sig"),
                file_name="phishing_risk_report_update1.csv",
                mime="text/csv",
                use_container_width=True,
            )
    except Exception as exc:
        st.error(f"Could not process this file: {exc}")
else:
    st.subheader("What changed in Update 1?")
    st.markdown("""
    **Context-aware keyword detection:** the app no longer flags a harmless
    mention of “verify account” by itself. It looks for combinations of
    payment/account wording with urgency, deadlines, or threats.

    **Compare every URL:** the sender's domain is checked against each URL
    domain individually. Every mismatch appears as its own finding with its
    own points in the report.

    **Transparent reports:** each fired rule has a rule ID, explanation,
    risk label, and point value.
    """)
    st.caption("Upload a CSV with a message column and an optional sender column to begin.")
