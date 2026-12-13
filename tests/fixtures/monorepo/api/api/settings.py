import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = True
INSTALLED_APPS = ["django.contrib.auth"]
