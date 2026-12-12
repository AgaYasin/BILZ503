FROM python:3.12-slim
RUN pip install --no-cache-dir "aiocoap>=0.4.12"
WORKDIR /app
COPY attacker.py .
CMD ["python", "-u", "attacker.py"]