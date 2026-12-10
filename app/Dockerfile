# TaskFlow - Incident Tracker container image
# Small official Python image
FROM python:3.12-slim

# Do not write .pyc files; show logs straight away
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app

# Install packages first (this layer is cached if requirements do not change)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application code
COPY . .

# Run as a normal user, not root (safer)
RUN useradd --create-home appuser && mkdir -p /app/data && chown -R appuser /app
USER appuser

# Default secret for local use only; override in production
ENV SECRET_KEY=change-me-in-production

EXPOSE 5000

# Docker checks the app every 30 seconds using the health endpoint
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/healthz')"

CMD ["python", "app.py"]
