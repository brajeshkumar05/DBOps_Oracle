#!/usr/bin/env bash
# Run a script of this folder with the project's virtual environment:  ./run.sh db_overview.py --owner LAB
cd "$(dirname "$0")" && exec .venv/bin/python "$@"
