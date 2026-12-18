FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir mcp

COPY server.py index.html ./

RUN mkdir -p /app/data

EXPOSE 8000

CMD ["python", "server.py"]
