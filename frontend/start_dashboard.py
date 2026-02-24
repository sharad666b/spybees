#!/usr/bin/env python3
"""
Simple script to start WebBox dashboard without debug mode
"""
import os
import sys

# Add web directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'web'))

# Change to webbox root directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Import app
from web.app import app, socketio

if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('reports', exist_ok=True)
    os.makedirs('uploads', exist_ok=True)

    print("🌐 WebBox Dashboard starting...")
    print("📍 Access at: http://localhost:3000")
    print("📍 Press Ctrl+C to stop")
    print("")

    # Run without debug mode for production
    socketio.run(app, host='0.0.0.0', port=3000, debug=False, allow_unsafe_werkzeug=True)
