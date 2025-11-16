"""Quick script to test and run the system."""
import sys
import os
import time
import subprocess
import threading

def start_backend():
    """Start backend server."""
    print("Starting backend API server...")
    os.system("python backend/main.py")

def start_frontend():
    """Start frontend server."""
    print("Starting frontend dashboard...")
    time.sleep(3)  # Wait for backend to start
    os.system("streamlit run frontend/app.py")

if __name__ == "__main__":
    print("=" * 60)
    print("Security Triage System - Startup")
    print("=" * 60)
    print()
    
    # Start backend in thread
    backend_thread = threading.Thread(target=start_backend, daemon=True)
    backend_thread.start()
    
    # Wait a bit for backend
    time.sleep(2)
    
    # Start frontend (will block)
    start_frontend()

