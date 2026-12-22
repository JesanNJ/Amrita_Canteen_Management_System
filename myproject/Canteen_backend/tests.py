from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient

from .serializers import RegisterSerializer


class RegisterPasswordHashingTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_register_hashes_password_and_allows_login(self):
        payload = {
            "username": "newstudent",
            "email": "newstudent@example.com",
            "password": "StrongPassword123!",
        }
        response = self.client.post("/api/register/", payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

        user = User.objects.get(username="newstudent")
        self.assertNotEqual(user.password, payload["password"])
        self.assertTrue(user.password.startswith("pbkdf2_sha256$"))
        self.assertTrue(user.check_password(payload["password"]))

        login_response = self.client.post(
            "/api/login/",
            {"username": "newstudent", "password": payload["password"]},
            format="json",
        )
        self.assertEqual(login_response.status_code, status.HTTP_200_OK)
        self.assertIn("access", login_response.data)

    def test_register_serializer_update_hashes_password(self):
        user = User.objects.create_user(
            username="existing",
            email="existing@example.com",
            password="OldPassword123!",
        )
        serializer = RegisterSerializer(
            instance=user,
            data={"password": "NewPassword456!"},
            partial=True,
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        updated_user = serializer.save()
        self.assertNotEqual(updated_user.password, "NewPassword456!")
        self.assertTrue(updated_user.check_password("NewPassword456!"))
