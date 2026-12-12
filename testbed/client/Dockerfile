FROM python:3.12-slim
RUN pip install --no-cache-dir "aiocoap>=0.4.12"
WORKDIR /app
COPY benign_client.py .
CMD ["python", "-u", "benign_client.py"]