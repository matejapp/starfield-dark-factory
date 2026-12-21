FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080

WORKDIR /srv
RUN mkdir -p /data
COPY app /srv/app

EXPOSE 8080
CMD ["python", "-m", "app.main"]
