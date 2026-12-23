FROM python:3.12-slim
# aiocoap yalnızca Message.decode (saf Python CoAP parse) için; DTLS/tinydtls YOK,
# bu yüzden derleyici bağımlılığı gerekmez.
RUN pip install --no-cache-dir scapy scikit-learn pandas "aiocoap==0.4.17"
WORKDIR /app
COPY extract_and_train.py .
CMD ["python", "-u", "extract_and_train.py"]