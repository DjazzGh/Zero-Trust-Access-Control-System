FROM python:3.11-slim

WORKDIR /app

# Copy the entire project
# Note: we use .dockerignore to avoid copying unnecessary files
COPY . .

# Ensure logs directory exists and is writable
RUN mkdir -p logs && chmod 777 logs

# Set Python path to include the current directory so imports like 'from lib.crypto_utils' work
ENV PYTHONPATH=/app

# Expose ports (for documentation)
EXPOSE 8001 8002 8003

# Default command (will be overridden in docker-compose for each service)
CMD ["python", "main.py"]
