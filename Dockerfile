FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PRIVACY_LENS_HOME=/var/lib/privacy-lens

WORKDIR /app

RUN groupadd --gid 10001 privacy-lens \
    && useradd --uid 10001 --gid 10001 --create-home privacy-lens \
    && install -d -m 0700 -o privacy-lens -g privacy-lens "$PRIVACY_LENS_HOME"

COPY pyproject.toml README.md requirements.txt ./
COPY src/ ./src/
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY .streamlit/config.toml ./.streamlit/config.toml

USER privacy-lens
EXPOSE 8000 8501

CMD ["python", "-m", "uvicorn", "privacy_lens.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
