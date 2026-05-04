FROM python:3.10

WORKDIR /app

# 🔥 FIX: ensure temp dirs exist
RUN mkdir -p /tmp /var/tmp

COPY . .

RUN pip install --no-cache-dir -r requirements.txt

CMD ["python", "main.py"]
