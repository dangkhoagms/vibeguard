import os

SECRET_KEY = 'django-insecure-__FAKE_ENTROPY__'
DEBUG = True
ALLOWED_HOSTS = ['*']

INSTALLED_APPS = ["django.contrib.auth", "rest_framework", "blog"]

REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny'],
}
