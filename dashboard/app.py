import json, os
from pathlib import Path
import streamlit as st
st.set_page_config(page_title="SentinelAI Security Dashboard", layout="wide")
st.title("SentinelAI — Security Events")
path = Path(os.getenv("SENTINELAI_AUDIT_PATH", "./data/audit.jsonl"))
if not path.exists():
    st.info("No audit events yet. Start the API and run the attack-lab requests.")
else:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    st.metric("Recorded events", len(rows))
    st.dataframe(rows, use_container_width=True)
