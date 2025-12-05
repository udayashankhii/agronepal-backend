from rest_framework import status
from django.utils import timezone
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from .serializers import (
    RegisterSerializer,
    OTPVerifySerializer,
    LoginSerializer,
    GoogleLoginSerializer,
)
from .models import User
from django.core.mail import send_mail
from rest_framework_simplejwt.exceptions import TokenError
from django.conf import settings

# Google Auth
from google.oauth2 import id_token
from google.auth.transport import requests

GOOGLE_CLIENT_ID = "546746297206-rt5ie770a29noedr9l7210nknrr5pqqh.apps.googleusercontent.com"


# ============================================================
# REGISTER WITH OTP
# ============================================================
class RegisterView(APIView):
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        user.is_active = False
        user.generate_otp()
        user.save()

        send_mail(
            "Your OTP Code",
            f"Your OTP is {user.otp}",
            "agrotests2@gmail.com",
            [user.email],
            fail_silently=False,
        )

        return Response(
            {"message": "User created. OTP sent to your email."},
            status=status.HTTP_201_CREATED,
        )


# ============================================================
# OTP VERIFY
# ============================================================
class OTPVerifyView(APIView):
    def post(self, request):
        serializer = OTPVerifySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]
        otp = serializer.validated_data["otp"]

        try:
            user = User.objects.get(email=email)

            if user.otp != otp:
                return Response({"error": "Invalid OTP."}, status=400)

            if user.otp_expiry and user.otp_expiry < timezone.now():
                return Response({"error": "OTP expired."}, status=400)

            # Activate user
            user.is_verified = True
            user.is_active = True
            user.otp = None
            user.otp_expiry = None
            user.save()

            tokens = RefreshToken.for_user(user)
            return Response(
                {
                    "access": str(tokens.access_token),
                    "refresh": str(tokens),
                    "role": user.role,
                }
            )

        except User.DoesNotExist:
            return Response({"error": "User not found."}, status=400)


# ============================================================
# NORMAL LOGIN
# ============================================================
class LoginView(APIView):
    def post(self, request):
        serializer = LoginSerializer(
            data=request.data, context={"request": request}
        )
        serializer.is_valid(raise_exception=True)

        data = serializer.validated_data

        if data["role"] == "user":
            redirect_to = "/"
        else:
            redirect_to = "/vendor-dashboard"

        return Response(
            {
                "access": data["access"],
                "refresh": data["refresh"],
                "role": data['role'],
                "redirect": redirect_to,
            }
        )


# ============================================================
# GOOGLE LOGIN (GIS ID TOKEN FLOW)
# ============================================================
class GoogleLoginView(APIView):
    def post(self, request):
        serializer = GoogleLoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        token = serializer.validated_data["token"]
        print("Received Google token:", token)

        try:
            # Verify Google Token
            idinfo = id_token.verify_oauth2_token(
                token,
                requests.Request(),
                GOOGLE_CLIENT_ID,
            )

            email = idinfo.get("email")
            name = idinfo.get("name")

            if not email:
                return Response(
                    {"error": "Google login failed: email not found"},
                    status=400,
                )

            # Create user if first login
            user, created = User.objects.get_or_create(email=email)

            if created:
                user.username = name or email.split("@")[0]
                user.role = "user"
                user.is_verified = True
                user.is_active = True
                user.save()

            tokens = RefreshToken.for_user(user)

            return Response(
                {
                    "access": str(tokens.access_token),
                    "refresh": str(tokens),
                    "role": user.role,
                    "redirect": "/",
                }
            )

        except ValueError as e:
            print("Google token verification error:", e)
            return Response({"error": "Invalid Google token"}, status=400)

        except Exception as e:
            print("Unexpected Google login error:", e)
            return Response({"error": "Something went wrong"}, status=500)


# ============================================================
# LOGOUT (TOKEN BLACKLIST)
# ============================================================
class LogoutView(APIView):
    def post(self, request):
        refresh_token = request.data.get("refresh_token")

        if not refresh_token:
            return Response({"error": "Refresh token required"}, status=400)

        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
            return Response({"message": "Logged out successfully"}, status=200)

        except TokenError as e:
            return Response({"error": str(e)}, status=400)

        except Exception as e:
            return Response({"error": f"Unexpected error: {e}"}, status=500)
