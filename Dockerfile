FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p uploads reports logs

ENV PORT=5000
ENV FLASK_DEBUG=false
ENV ALLOWED_ORIGINS=http://localhost:5000
ENV ANALYSIS_TIMEOUT=60
ENV UPLOAD_FOLDER=uploads
ENV REPORTS_FOLDER=reports
ENV LOGS_FOLDER=logs

EXPOSE 5000

CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:5000", "--workers", "2", "--timeout", "120"]
