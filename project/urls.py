"""
URL configuration for project project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path, re_path, include
from django.conf import settings
from django.views.static import serve
from project import views

urlpatterns = [
    re_path(r'^static/(?P<path>.*)$', serve, {'document_root': settings.STATIC_ROOT}),
    re_path(r'^media/(?P<path>.*)$', serve, {'document_root': settings.MEDIA_ROOT}),
    path('admin/', admin.site.urls),
    path('', views.most_requested, name='most_requested'),
    path('api/most-requested/', views.most_requested_api, name='most_requested_api'),
    path('most-path/', views.most_requested_path, name='most_path'),
    path('api/most-path/', views.most_requested_path_api, name='most_path_api'),
    path('ip-terminal/', views.graph_screen, name='ip_terminal'),
    path('api/ip-terminal/', views.graph_request, name='ip_terminal_api'),
    path('ip/info/', views.get_ip, name='ip_info'),
    re_path(r'^ip/(?:(?P<ip>[^/]+)/)?$', views.get_ip, name='get_ip'),
    path('graph/', views.graph_screen, name='graph_screen'),
    path('graph/request/', views.graph_request, name='graph_request'),
    path('attacks/', views.attacks, name='attacks'),
]
