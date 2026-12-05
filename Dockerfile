FROM python:3.12.9-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir '.[test]' && useradd --uid 10001 --create-home lab
COPY tests ./tests
COPY compose.yaml ./compose.yaml
USER 10001:10001
CMD ["uvicorn", "testbed.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
