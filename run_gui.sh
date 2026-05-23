#!/bin/bash
echo "Starting Packet Sniffer GUI (requires sudo for live capture)..."
if [ "$EUID" -ne 0 ]; then
    echo "NOTE: Running without root — starting in Demo Mode."
    echo "      For live capture: sudo bash run_gui.sh"
fi
python3 gui.py
