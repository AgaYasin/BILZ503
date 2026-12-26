FROM python:3.12-slim
# aiocoap yalnızca Message.decode (saf Python CoAP parse) için; DTLS/tinydtls YOK,
# bu yüzden derleyici bağımlılığı gerekmez. Sürümler kurulu imajdan sabitlendi (iter 9).
RUN pip install --no-cache-dir numpy==2.5.5 pandas==3.1.2 scikit-learn==1.10.0 scapy==2.8.0 "aiocoap==0.4.17"
WORKDIR /app
COPY extract_features.py evalcore.py evaluate.py confirm.py test_confirm.py diag_warmup.py gate_sham.py diag_latency.py ./
CMD ["python", "-u", "extract_features.py"]
