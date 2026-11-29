FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements-dev.txt requirements.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY cloudguard cloudguard
RUN useradd -m scanner && chown -R scanner /app
USER scanner
ENTRYPOINT ["python", "-m", "cloudguard"]
CMD ["demo"]
