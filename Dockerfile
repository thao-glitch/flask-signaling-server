FROM python:3.11-slim

WORKDIR /app

# No system dependencies needed (gcc was only for eventlet)

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Expose port
EXPOSE 5000

# Run Flask-SocketIO (shell form so $PORT expands)
CMD gunicorn --worker-class gthread --workers 1 --threads 10 --bind 0.0.0.0:${PORT:-5000} --timeout 120 signaling_server:app
