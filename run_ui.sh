#!/usr/bin/env bash
# Start the DBOps web page on this Mac only (127.0.0.1) and open http://localhost:8501
cd "$(dirname "$0")" && exec .venv/bin/streamlit run ora_explorer.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
