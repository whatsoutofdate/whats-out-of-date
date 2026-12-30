FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY presets ./presets
# The themes that come with the app. Your own go in the config folder, under themes/.
COPY themes ./themes
# The styles (text size, spacing, font) that come with the app. Your own go under styles/.
COPY styles ./styles
# The host install scripts, which the app hands out under /install/ so a host can fetch them from here.
COPY host-scripts ./host-scripts
# The commit and release the image was built from, so the app can track itself (the `self` preset). CI passes it.
ARG WOOD_COMMIT=""
ARG WOOD_VERSION=""
ENV WOOD_CONFIG=/config/config.yaml WOOD_DATA=/data PYTHONUNBUFFERED=1 WOOD_COMMIT=$WOOD_COMMIT WOOD_VERSION=$WOOD_VERSION
EXPOSE 8099
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8099/healthz')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8099"]
