FROM python:3.12-slim
RUN pip install --no-cache-dir scapy scikit-learn pandas
WORKDIR /app
COPY extract_and_train.py .
CMD ["python", "-u", "extract_and_train.py"]