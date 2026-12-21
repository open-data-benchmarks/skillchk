FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir . && useradd -m appuser
USER appuser
ENTRYPOINT ["skillchk", "mcp"]
