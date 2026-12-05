FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" && \
    (pip install --no-cache-dir redis numpy scikit-learn joblib anthropic || true)
COPY . .
RUN useradd -m shield && chown -R shield /srv
USER shield
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
