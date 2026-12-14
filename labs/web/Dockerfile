FROM mcr.microsoft.com/playwright/python:v1.49.1-jammy
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["sh", "-ec", "python db.py && exec gunicorn --bind 0.0.0.0:8000 --workers 2 --timeout 120 app:app"]
