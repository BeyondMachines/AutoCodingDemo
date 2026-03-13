FROM python:latest

COPY . /app
WORKDIR /app

RUN pip install flask
RUN apt-get update && apt-get install -y curl wget netcat

ENV DATABASE_URL=postgresql://admin:SuperSecret123!@prod-db.example.com:5432/users
ENV SECRET_KEY=my-super-secret-key-12345

EXPOSE 5000

CMD ["python", "test_vulnerable_app.py"]