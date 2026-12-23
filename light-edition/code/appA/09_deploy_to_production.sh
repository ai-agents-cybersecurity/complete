# Option 1: Deploy to Heroku (Free tier available)
heroku create your-security-agent
git push heroku main

# Option 2: Deploy to AWS Lambda
zip -r function.zip app.py requirements.txt
aws lambda create-function --function-name security-agent \
    --zip-file fileb://function.zip --handler app.lambda_handler \
    --runtime python3.9 --role arn:aws:iam::YOUR_ROLE

# Option 3: Docker Container
echo "FROM python:3.9
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
CMD ['python', 'app.py']" > Dockerfile

docker build -t security-agent .
docker run -p 5000:5000 security-agent
