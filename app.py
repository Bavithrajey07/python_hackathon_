import streamlit as st
import pandas as pd
from phishing_detector import detect_phishing, read_messages

st.set_page_config(page_title="Phishing Pattern Screener", page_icon="🛡️", layout="wide")

st.title("🛡️ Email & Message Phishing Pattern Screener")
st.caption("Transparent, rule-based screening using Python and regular expressions.")
st.info("This prototype highlights suspicious indicators. It does not determine with certainty whether a message is malicious.")

with st.sidebar:
    st.header("How it works")
    st.write("1. Upload a TXT or CSV file.")
    st.write("2. The app extracts email addresses and URLs.")
    st.write("3. Transparent rules identify suspicious patterns.")
    st.write("4. Review and download the reason-by-reason report.")
    st.caption("CSV columns: message/text/body/content and optional sender/from/email.")

uploaded = st.file_uploader("Upload messages (.txt or .csv)", type=["txt", "csv"])

if uploaded:
    try:
        messages = read_messages(uploaded)
        if not messages:
            st.warning("No messages were found in this file.")
        else:
            results = [detect_phishing(item["message"], item.get("sender", "")) for item in messages]
            high = sum(r["risk_level"] == "High" for r in results)
            medium = sum(r["risk_level"] == "Medium" for r in results)
            low = sum(r["risk_level"] == "Low" for r in results)

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Messages scanned", len(results))
            c2.metric("High risk", high)
            c3.metric("Medium risk", medium)
            c4.metric("Low risk", low)

            st.subheader("Screening results")
            summary = pd.DataFrame([{
                "Message": i + 1,
                "Sender": r["sender"],
                "Risk score": r["risk_score"],
                "Risk level": r["risk_level"],
                "URLs found": r["url_count"],
                "Extracted emails": r["extracted_emails"],
                "Extracted URLs": r["extracted_urls"],
            } for i, r in enumerate(results)])
            st.dataframe(summary, use_container_width=True, hide_index=True)

            st.subheader("Reason-by-reason analysis")
            detail_rows = []
            for i, result in enumerate(results, start=1):
                with st.expander(f"Message {i} · {result['risk_level']} risk · {result['risk_score']}/100"):
                    st.write("**Sender:**", result["sender"])
                    st.write("**Message:**", result["message"])
                    st.write("**Extracted email addresses:**", result["extracted_emails"])
                    st.write("**Extracted URLs:**", result["extracted_urls"])
                    for reason in result["reasons"]:
                        st.write(f"- **{reason['risk']}** — {reason['indicator']} (+{reason['points']} points)")
                for reason in result["reasons"]:
                    detail_rows.append({
                        "Message ID": i,
                        "Sender": result["sender"],
                        "Risk score": result["risk_score"],
                        "Overall risk": result["risk_level"],
                        "Reason": reason["indicator"],
                        "Indicator risk": reason["risk"],
                        "Points": reason["points"],
                    })

            st.subheader("Detailed risk report")
            report = pd.DataFrame(detail_rows)
            st.dataframe(report, use_container_width=True, hide_index=True)
            st.download_button(
                "⬇️ Download detailed CSV report",
                report.to_csv(index=False).encode("utf-8-sig"),
                file_name="phishing_risk_report.csv",
                mime="text/csv",
                use_container_width=True,
            )
    except Exception as exc:
        st.error(f"Could not process this file: {exc}")
else:
    st.subheader("Try the demo data")
    st.write("A sample CSV is included in the project ZIP at `samples/messages.csv`.")
    st.write("Upload it above to see the dashboard and generated report.")
    st.markdown("""
    **Detection rules include**
    - Urgent payment wording in context
    - Missing sender address
    - Sender domain differing from a linked domain
    - Common URL shorteners and IP-address URLs
    - Multiple links and internationalized domain indicators
    """)
