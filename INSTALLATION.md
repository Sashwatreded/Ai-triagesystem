# Installation Guide

## Prerequisites

- Python 3.8 or higher
- pip (Python package installer)
- MongoDB (optional, for persistent storage)
- Elasticsearch (optional, for advanced search)

## Step 1: Clone or Download the Project

```bash
cd security-triage-system
```

## Step 2: Create Virtual Environment (Recommended)

```bash
python -m venv venv

# On Windows
venv\Scripts\activate

# On Linux/Mac
source venv/bin/activate
```

## Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

## Step 4: Generate Sample Datasets

```bash
python datasets/generate_sample_data.py
```

This will create sample log files in the `datasets/` directory.

## Step 5: Configure Environment (Optional)

Create a `.env` file in the root directory:

```env
API_HOST=0.0.0.0
API_PORT=5000
DEBUG=True
MONGODB_URI=mongodb://localhost:27017/
MONGODB_DB=security_triage
ELASTICSEARCH_HOST=localhost
ELASTICSEARCH_PORT=9200
TI_API_URL=http://localhost:8000/ti/check
TI_API_KEY=your_api_key_here
```

## Step 6: Start the Backend API

```bash
python backend/main.py
```

The API will start on `http://localhost:5000`

## Step 7: Start the Frontend Dashboard

Open a new terminal and run:

```bash
streamlit run frontend/app.py
```

The dashboard will open in your browser at `http://localhost:8501`

## MongoDB Setup (Optional)

If you want to use MongoDB for persistent storage:

1. Install MongoDB: https://www.mongodb.com/try/download/community

2. Start MongoDB service:
```bash
# Windows
net start MongoDB

# Linux/Mac
sudo systemctl start mongod
```

3. The application will automatically connect and create collections.

## Troubleshooting

### Port Already in Use

If port 5000 or 8501 is already in use:

1. Backend: Change `API_PORT` in `.env` or `backend/config.py`
2. Frontend: Use `streamlit run frontend/app.py --server.port 8502`

### Import Errors

Make sure you're in the project root directory and virtual environment is activated.

### MongoDB Connection Errors

The system will fall back to in-memory storage if MongoDB is not available. This is fine for development.

## Quick Start

1. Install dependencies: `pip install -r requirements.txt`
2. Generate sample data: `python datasets/generate_sample_data.py`
3. Start backend: `python backend/main.py`
4. Start frontend: `streamlit run frontend/app.py`
5. Access dashboard: http://localhost:8501

## API Usage

Once the backend is running, you can test the API:

```bash
# Health check
curl http://localhost:5000/health

# Get alerts
curl http://localhost:5000/api/alerts

# Get statistics
curl http://localhost:5000/api/stats
```

For detailed API documentation, see `API_DOCUMENTATION.md`

