FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/py-brain:/app

WORKDIR /app
COPY py-brain/requirements.txt ./py-brain/requirements.txt
RUN pip install --no-cache-dir -r py-brain/requirements.txt

COPY py-brain/ ./py-brain/
COPY k8s/ ./k8s/
COPY run_web.py ./run_web.py

RUN useradd -r -m -s /usr/sbin/nologin opspilot && chown -R opspilot:opspilot /app
USER opspilot

EXPOSE 8888
CMD ["python", "run_web.py", "--host", "0.0.0.0", "--port", "8888", "--no-browser"]
