# API Documentation

## Base URL

```
http://localhost:5000/api
```

## Endpoints

### Health Check

**GET** `/health`

Check API health status.

**Response:**
```json
{
  "status": "healthy",
  "timestamp": "2024-01-01T12:00:00"
}
```

---

### Ingest Logs

**POST** `/api/logs/ingest`

Ingest security logs for analysis.

**Request Body:**
```json
{
  "logs": [
    "EventID=\"4625\" TimeGenerated=\"2024-01-01 12:00:00\" ...",
    "Log entry 2",
    "Log entry 3"
  ],
  "format": "auto"
}
```

**Parameters:**
- `logs` (array, required): List of log entries
- `format` (string, optional): Log format - `auto`, `windows`, `linux`, `firewall`, `json`

**Response:**
```json
{
  "status": "success",
  "alerts_created": 10,
  "alerts": [...],
  "total_alerts": 100
}
```

---

### Get Alerts

**GET** `/api/alerts`

Retrieve alerts with optional filtering.

**Query Parameters:**
- `severity` (string, optional): Filter by severity - `Low`, `Medium`, `High`, `Critical`
- `limit` (integer, optional): Maximum number of results (default: 100)
- `offset` (integer, optional): Pagination offset (default: 0)

**Example:**
```
GET /api/alerts?severity=High&limit=50
```

**Response:**
```json
{
  "alerts": [...],
  "total": 150,
  "limit": 50,
  "offset": 0
}
```

---

### Get Alert by ID

**GET** `/api/alerts/{alert_id}`

Get specific alert details.

**Example:**
```
GET /api/alerts/ALERT-000001
```

**Response:**
```json
{
  "alert_id": "ALERT-000001",
  "severity": "High",
  "threat_score": 0.85,
  "timestamp": "2024-01-01T12:00:00",
  ...
}
```

---

### Get Incidents

**GET** `/api/incidents`

Get all correlated incidents.

**Response:**
```json
{
  "incidents": [...],
  "total": 10
}
```

---

### Get Incident by ID

**GET** `/api/incidents/{incident_id}`

Get specific incident with related alerts.

**Example:**
```
GET /api/incidents/INC-000001
```

**Response:**
```json
{
  "incident_id": "INC-000001",
  "alert_count": 5,
  "max_severity": "High",
  "alerts": [...]
}
```

---

### Get Statistics

**GET** `/api/stats`

Get system statistics.

**Response:**
```json
{
  "total_alerts": 150,
  "total_incidents": 10,
  "severity_distribution": {
    "Critical": 5,
    "High": 20,
    "Medium": 50,
    "Low": 75
  },
  "recent_alerts_24h": 25
}
```

---

### Check Threat Intelligence

**POST** `/api/ti/check`

Check indicator against threat intelligence.

**Request Body:**
```json
{
  "type": "ip",
  "indicator": "192.168.1.100"
}
```

**Parameters:**
- `type` (string, required): Indicator type - `ip`, `domain`, `hash`
- `indicator` (string, required): Indicator value

**Response:**
```json
{
  "ip": "192.168.1.100",
  "is_malicious": true,
  "threat_types": ["Known Malicious IP"],
  "confidence": 0.9,
  "sources": ["Local TI Database"]
}
```

---

## Error Responses

All errors return a JSON object:

```json
{
  "error": "Error message"
}
```

**HTTP Status Codes:**
- `200`: Success
- `201`: Created
- `400`: Bad Request
- `404`: Not Found
- `500`: Internal Server Error

## Example Usage

### Python

```python
import requests

# Ingest logs
response = requests.post('http://localhost:5000/api/logs/ingest', json={
    'logs': ['Log entry 1', 'Log entry 2'],
    'format': 'auto'
})

# Get alerts
response = requests.get('http://localhost:5000/api/alerts?severity=High')
alerts = response.json()

# Check threat intelligence
response = requests.post('http://localhost:5000/api/ti/check', json={
    'type': 'ip',
    'indicator': '192.168.1.100'
})
ti_result = response.json()
```

### cURL

```bash
# Ingest logs
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{"logs": ["Log 1", "Log 2"], "format": "auto"}'

# Get alerts
curl http://localhost:5000/api/alerts?severity=High

# Get statistics
curl http://localhost:5000/api/stats
```

