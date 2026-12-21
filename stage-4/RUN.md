# Exposure service, stage 4

Build and start (from the repository root, no manual setup, no outbound network needed at run time):

```
docker build -t exposure-s4 stage-4 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s4-data:/data exposure-s4
```

The service listens on `0.0.0.0:$PORT` (default 8080). `GET /health` returns `200 {"status":"ok"}`.
State is kept under `/data`; mount a volume there to keep it across container restarts.

Unit tests (Python 3.12, standard library only), from the `stage-4` folder:

```
python -m unittest
```
