FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bastion ./bastion
COPY tests ./tests
EXPOSE 8003
CMD ["uvicorn", "bastion.app:app", "--host", "0.0.0.0", "--port", "8003"]
