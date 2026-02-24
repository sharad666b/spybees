#!/bin/bash
# WebBox Web Dashboard Launcher

echo "🌐 Starting WebBox Web Dashboard..."
echo ""

# Check if venv exists
if [ ! -d "venv" ]; then
    echo "❌ Virtual environment not found!"
    echo "Please run: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
    exit 1
fi

# Activate venv
source venv/bin/activate

# Install/update Flask dependencies if needed
echo "📦 Checking Flask dependencies..."
pip install flask flask-socketio python-socketio eventlet -q

echo ""
echo "✅ Starting web server..."
echo "📍 Dashboard will be available at: http://localhost:5000"
echo ""
echo "Press Ctrl+C to stop the server"
echo ""

# Run the web app
cd web && python app.py
