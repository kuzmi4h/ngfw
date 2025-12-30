#!/bin/bash
# Script to run the nftables web interface

# Install dependencies
pip install -r requirements.txt

# Run the application
cd app
python3 app.py