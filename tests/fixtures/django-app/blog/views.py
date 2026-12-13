from django.db import connection
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from rest_framework.permissions import AllowAny
from rest_framework.viewsets import ModelViewSet


def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT * FROM blog_post WHERE title LIKE '%{q}%'")
        return cursor.fetchall()


def search_safe(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM blog_post WHERE title = %s", [q])
        return cursor.fetchall()


def banner(request):
    return mark_safe(request.GET["msg"])


@csrf_exempt
def update_post(request, pk):
    Post.objects.filter(pk=pk).update(title=request.POST["title"])


@csrf_exempt
def stripe_webhook(request):
    return verify_and_handle(request)


class PostViewSet(ModelViewSet):
    queryset = Post.objects.all()
    permission_classes = [AllowAny]
