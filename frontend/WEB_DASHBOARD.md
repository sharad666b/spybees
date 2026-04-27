# 🌐 WebBox Web Dashboard

Professional web-based interface for WebBox security scanner.

## Features

✅ **Modern Web UI** - Clean, responsive Bootstrap 5 interface
✅ **Real-Time Updates** - Live scan progress via WebSocket
✅ **Easy Scan Management** - Start, monitor, and manage scans from browser
✅ **Report Viewer** - Browse and view all scan reports
✅ **No Command Line** - Everything accessible through the web interface
✅ **Multi-Tab Support** - Monitor multiple scans simultaneously

## Quick Start

### 1. Install Flask Dependencies

If you're using the virtual environment (recommended):

```bash
# Activate venv if not already activated
source venv/bin/activate

# Install Flask and dependencies
pip install flask flask-socketio python-socketio eventlet
```

### 2. Start the Web Dashboard

**Option A: Use the launcher script (easiest)**
```bash
./run_web.sh
```

**Option B: Manual start**
```bash
cd web
python app.py
```

### 3. Access the Dashboard

Open your browser and go to:
```
http://localhost:5000
```

## 🎯 Using the Dashboard

### Dashboard Home
- View active scans
- See scan history
- Quick statistics
- One-click access to all features

### Starting a New Scan

1. Click **"New Scan"** button
2. Enter target URL (e.g., `http://testphp.vulnweb.com`)
3. Select scan profile:
   - **Quick** - 5 minutes, low-hanging fruit
   - **Standard** - 30 minutes, balanced scan
   - **Deep** - 60 minutes, comprehensive
4. (Optional) Select specific modules
5. (Optional) Add authentication, proxy, etc.
6. Click **"Start Scan"**

### Real-Time Monitoring

Once a scan starts, you'll see:
- **Live Log** - Real-time command output
- **Findings** - Security issues as they're discovered
- **Progress** - Visual progress indicator
- **Statistics** - Finding counts by severity

### Viewing Reports

1. Go to **"Reports"** page
2. Browse all generated reports
3. Click **"View HTML Report"** to see full report
4. Download JSON for automation

## 🎨 Interface Overview

### Color Coding
- 🔴 **Critical** - Red
- 🟠 **High** - Orange
- 🟡 **Medium** - Yellow
- 🔵 **Low** - Blue
- ⚪ **Info** - Gray

### Status Indicators
- ⏳ **Running** - Scan in progress
- ✅ **Completed** - Scan finished successfully
- ❌ **Failed** - Scan encountered errors

## 🔧 Configuration

### Port Configuration
Default port is 5000. To change:

Edit `web/app.py`:
```python
socketio.run(app, host='0.0.0.0', port=8080, debug=True)
```

### External Access
To allow access from other machines:

```python
# Already configured for external access (0.0.0.0)
socketio.run(app, host='0.0.0.0', port=5000)
```

Then access from other machines:
```
http://YOUR_IP_ADDRESS:5000
```

### Production Deployment

For production use with Gunicorn:

```bash
pip install gunicorn

gunicorn --worker-class eventlet -w 1 --bind 0.0.0.0:5000 web.app:app
```

## 📋 API Endpoints

The dashboard also provides REST API endpoints:

### Start Scan
```http
POST /api/scan/start
Content-Type: application/json

{
  "target": "https://example.com",
  "profile": "quick",
  "modules": ["security_headers", "info_disclosure"]
}
```

### Get Scan Status
```http
GET /api/scan/<scan_id>
```

### List All Scans
```http
GET /api/scans
```

### Get Available Modules
```http
GET /api/modules
```

## 🚀 Advanced Features

### WebSocket Events

Subscribe to real-time updates:

```javascript
const socket = io();

socket.on('scan_log', (data) => {
    console.log('Log:', data.message);
});

socket.on('scan_finding', (data) => {
    console.log('Finding:', data.title, data.severity);
});

socket.on('scan_completed', (data) => {
    console.log('Scan finished!');
});
```

### Custom Modules

Add your own scanning modules and they'll automatically appear in the UI.

## 🐛 Troubleshooting

### Port Already in Use
```bash
# Check what's using port 5000
lsof -i :5000

# Kill the process or change port in app.py
```

### WebSocket Connection Issues
- Check firewall settings
- Ensure eventlet is installed: `pip install eventlet`
- Try using a different browser

### Can't Connect from Other Machines
- Check if host is set to `0.0.0.0` (not `127.0.0.1`)
- Check firewall allows port 5000
- Verify you're using the correct IP address

## 📱 Mobile Access

The dashboard is fully responsive and works on:
- 📱 Mobile phones
- 📱 Tablets
- 💻 Desktop browsers

## 🔐 Security Notes

### For Development Only
The current configuration is for **development/local use**. For production:

1. **Change SECRET_KEY** in `web/app.py`
2. **Add authentication** (login system)
3. **Use HTTPS** (reverse proxy with nginx)
4. **Rate limiting** for API endpoints
5. **Input validation** and sanitization

### Access Control
Consider adding authentication if deploying on a network:
- Basic HTTP auth
- OAuth integration
- JWT tokens

## 🎓 Tips & Tricks

### Multiple Scans
- Open dashboard in multiple browser tabs
- Each tab can monitor different scans
- Real-time updates across all tabs

### Keyboard Shortcuts
- `Ctrl/Cmd + N` - New scan (when implemented)
- `Ctrl/Cmd + R` - Refresh dashboard
- `Ctrl/Cmd + W` - Close tab

### Browser Recommendations
Works best with:
- Chrome/Chromium
- Firefox
- Safari
- Edge

## 📊 Screenshots

### Dashboard
- Active scans overview
- Quick statistics
- Recent scan history

### New Scan Form
- Easy target input
- Profile selection
- Module customization
- Advanced options

### Real-Time Monitor
- Live log stream
- Finding alerts
- Progress tracking

### Reports Gallery
- All reports in one place
- Quick preview
- Easy export

## 🆘 Support

Issues? Questions?
1. Check this documentation
2. Review browser console for errors
3. Check Flask logs in terminal
4. Verify all dependencies installed

---

**Enjoy the WebBox Web Dashboard!** 🎉
