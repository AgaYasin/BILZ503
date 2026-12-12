FROM python:3.12-slim
RUN pip install --no-cache-dir "aiocoap>=0.4.12"
WORKDIR /app
COPY coap_server.py .
CMD ["python", "-u", "coap_server.py"]