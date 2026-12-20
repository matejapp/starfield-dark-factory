# Exposure service, stage 3

Build and start (from the repository root, no manual setup, no outbound network needed at run time):

```
docker build -t exposure-s3 stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s3-data:/data exposure-s3
```

The service listens on `0.0.0.0:$PORT` (default 8080). `GET /health` returns `200 {"status":"ok"}`.
State is kept under `/data`; mount a volume there to keep it across container restarts.

Unit tests (Python 3.12, standard library only), from the `stage-3` folder:

```
python -m unittest
```
