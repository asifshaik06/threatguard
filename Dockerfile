FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt "moto[server]"

COPY . .

RUN adduser --disabled-password --gecos "" appuser \
    && sed -i 's/\r$//' start.sh \
    && chmod +x start.sh \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["bash", "start.sh"]
