# Use a specific Python version
FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy the application code
COPY . /app/

# Install Python dependencies
RUN pip install --no-cache-dir -e .

# Create directories for code and output
RUN mkdir -p /app/code /app/output

# Define volume mount points
VOLUME /app/code
VOLUME /app/output

# Command to run the application
CMD ["python", "run_semgrep.py", "--app", "/app/code", "--output", "/app/output", "--graph", "/app/output/augmented_graph.gml"] 