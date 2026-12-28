FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scopr ./scopr
EXPOSE 8000
CMD ["uvicorn", "scopr.server.main:app", "--host", "0.0.0.0", "--port", "8000"]
