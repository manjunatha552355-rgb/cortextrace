// Seed of popular package names per ecosystem for typosquat checks (item 12). The spec asks for the top 10,000; this
// seed ships the most-downloaded few hundred, and a full list is imported offline with `packages.import_top`
// (Settings > Packages) or synced from the fleet server. ponytail: seed list only; import the full top lists in fleet mode.
export const TOP_PACKAGES: Record<string, string[]> = {
  npm: `react react-dom lodash axios express typescript chalk commander debug moment request tslib uuid vue webpack
    jquery dotenv yargs fs-extra glob minimist semver async body-parser classnames core-js eslint prettier jest mocha
    chai sinon babel-core @babel/core @babel/preset-env @babel/runtime next nuxt angular @angular/core rxjs redux
    react-redux react-router react-router-dom styled-components tailwindcss postcss autoprefixer sass less vite rollup
    esbuild parcel nodemon ts-node cross-env rimraf mkdirp inquirer ora ws socket.io socket.io-client mongoose
    mongodb mysql mysql2 pg sequelize typeorm prisma @prisma/client knex redis ioredis jsonwebtoken bcrypt bcryptjs
    passport cors helmet morgan cookie-parser multer nodemailer sharp jimp cheerio puppeteer playwright
    @playwright/test selenium-webdriver underscore ramda immutable date-fns dayjs luxon numeral validator joi yup zod
    ajv qs query-string node-fetch got superagent form-data mime mime-types iconv-lite colors bluebird q graphql
    apollo-server @apollo/client graphql-tag aws-sdk @aws-sdk/client-s3 firebase firebase-admin stripe twilio
    @types/node @types/react @types/jest @types/express electron electron-builder vitest @vitejs/plugin-react
    svelte solid-js preact lit three d3 chart.js echarts highlight.js marked markdown-it handlebars ejs pug mustache
    winston pino bunyan log4js yaml js-yaml xml2js fast-xml-parser csv-parse papaparse xlsx pdfkit archiver
    adm-zip tar zlib jszip shelljs execa cross-spawn chokidar node-cron cron bull bullmq kafkajs amqplib
    http-proxy http-proxy-middleware serve serve-static compression connect koa fastify hapi @hapi/hapi
    restify nestjs @nestjs/core @nestjs/common class-validator class-transformer reflect-metadata
    eslint-plugin-react eslint-config-airbnb eslint-plugin-import husky lint-staged concurrently npm-run-all
    jsdom enzyme @testing-library/react @testing-library/jest-dom supertest nock msw faker @faker-js/faker
    openai @anthropic-ai/sdk langchain @langchain/core @modelcontextprotocol/sdk ai @google/generative-ai
    cohere-ai ollama tiktoken gpt-3-encoder pdf-parse mammoth turndown sanitize-html dompurify xss
    react-native expo @react-navigation/native react-query @tanstack/react-query swr axios-retry p-limit
    p-queue lru-cache node-cache keyv nanoid shortid cuid crypto-js bn.js ethers web3 buffer events
    process path-browserify util stream-browserify string_decoder safe-buffer inherits once wrappy
    readable-stream through2 pump end-of-stream ms supports-color has-flag ansi-styles strip-ansi
    color-convert escape-string-regexp picocolors kleur yocto-queue`.split(/\s+/).filter(Boolean),
  pypi: `requests urllib3 boto3 botocore setuptools certifi idna charset-normalizer typing-extensions python-dateutil
    s3transfer six pyyaml numpy packaging pip wheel cryptography cffi pycparser jmespath attrs pandas pyasn1
    rsa google-api-core protobuf pytz click jinja2 markupsafe pydantic pydantic-core importlib-metadata zipp
    platformdirs filelock virtualenv pyparsing tomli wrapt pluggy pytest iniconfig exceptiongroup colorama
    awscli docutils pyjwt requests-oauthlib oauthlib cachetools google-auth grpcio aiohttp yarl multidict
    frozenlist aiosignal async-timeout sqlalchemy greenlet psutil werkzeug flask itsdangerous django
    djangorestframework fastapi starlette uvicorn anyio sniffio h11 httpx httpcore scipy matplotlib pillow
    kiwisolver cycler fonttools contourpy scikit-learn joblib threadpoolctl tqdm regex lxml beautifulsoup4
    soupsieve html5lib openpyxl et-xmlfile xlrd tabulate rich pygments markdown-it-py mdurl tensorflow keras
    torch torchvision transformers tokenizers huggingface-hub safetensors datasets accelerate sentencepiece
    openai anthropic langchain langchain-core langchain-openai langchain-community tiktoken llama-index
    chromadb faiss-cpu sentence-transformers nltk spacy gensim networkx sympy mpmath seaborn plotly dash
    streamlit gradio jupyter notebook ipython ipykernel jupyterlab nbformat nbconvert traitlets tornado
    pyzmq jedi parso prompt-toolkit wcwidth decorator pexpect ptyprocess redis celery kombu amqp vine
    billiard psycopg2 psycopg2-binary pymysql mysqlclient pymongo motor elasticsearch paramiko bcrypt
    pynacl fabric invoke black isort flake8 pycodestyle pyflakes mypy mypy-extensions pylint astroid
    coverage pytest-cov pytest-mock mock tox nox poetry pipenv twine build hatchling flit setuptools-scm
    toml tomlkit python-dotenv environs marshmallow cerberus jsonschema referencing rpds-py simplejson
    ujson orjson msgpack cloudpickle dill pyarrow polars dask distributed numba llvmlite opencv-python
    imageio scikit-image shapely pyproj geopandas fiona gunicorn waitress gevent eventlet websockets
    websocket-client selenium playwright scrapy pyopenssl service-identity twisted zope-interface
    azure-core azure-storage-blob azure-identity msal google-cloud-storage google-cloud-bigquery
    kubernetes docker ansible pywin32 pyinstaller cython pybind11 deprecated retry tenacity backoff
    structlog loguru sentry-sdk prometheus-client opentelemetry-api opentelemetry-sdk grpcio-tools`.split(/\s+/).filter(Boolean),
  cargo: `serde serde_json tokio rand clap syn quote proc-macro2 log anyhow thiserror regex reqwest hyper futures
    chrono lazy_static once_cell libc bytes itertools tracing env_logger base64 uuid url http tower axum
    actix-web rayon crossbeam parking_lot smallvec bitflags cfg-if memchr time toml walkdir tempfile`.split(/\s+/).filter(Boolean),
  rubygems: `rails rake bundler rack json nokogiri activesupport activerecord actionpack puma rspec rspec-core
    minitest thor i18n tzinfo concurrent-ruby builder mail devise sidekiq redis pg mysql2 sqlite3 faraday
    httparty rubocop pry byebug capybara selenium-webdriver aws-sdk-core jwt bcrypt`.split(/\s+/).filter(Boolean),
  go: `github.com/stretchr/testify github.com/spf13/cobra github.com/spf13/viper github.com/gin-gonic/gin
    github.com/gorilla/mux github.com/sirupsen/logrus go.uber.org/zap github.com/pkg/errors
    github.com/google/uuid github.com/golang/protobuf google.golang.org/grpc github.com/go-redis/redis
    github.com/lib/pq gorm.io/gorm github.com/labstack/echo github.com/aws/aws-sdk-go golang.org/x/crypto
    golang.org/x/net golang.org/x/sys github.com/prometheus/client_golang k8s.io/client-go`.split(/\s+/).filter(Boolean),
};
