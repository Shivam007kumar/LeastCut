FROM python:3.12-slim

WORKDIR /opt/leastcut
COPY pyproject.toml README.md ./
COPY src/ src/
COPY web/ web/
RUN pip install --no-cache-dir ".[web]"

WORKDIR /work
EXPOSE 8000
ENTRYPOINT ["leastcut"]
CMD ["--help"]
