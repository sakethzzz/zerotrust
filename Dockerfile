FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ZT_POLICY_FILE=/app/policies/agents.yaml ZT_AUDIT_FILE=/app/data/audit.jsonl
WORKDIR /app
COPY pyproject.toml .
COPY src ./src
COPY policies ./policies
COPY dashboard ./dashboard
RUN pip install --no-cache-dir .
RUN useradd --create-home --uid 10001 broker && mkdir -p /app/data && chown -R broker:broker /app
USER broker
EXPOSE 8080
CMD ["uvicorn","zerotrust.app:app","--host","0.0.0.0","--port","8080"]
