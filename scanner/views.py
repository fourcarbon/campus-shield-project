import re

from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.shortcuts import redirect, render
import requests

from .models import ScanHistory
from .services import (
    build_history_string,
    is_signup_open,
    is_user_allowed_by_limit,
    is_within_minute_limit,
    scan_file_virustotal,
    scan_url_virustotal,
    summarize_with_ai,
)


def _normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def _get_live_stats() -> dict:
    all_entries = list(ScanHistory.objects.values_list("summary_line", flat=True))
    total_searches = len(all_entries)
    malicious_count = sum(
        1
        for line in all_entries
        if re.search(r"\(\s*malicious\s*\)", (line or ""), flags=re.IGNORECASE)
    )
    malicious_pct = round((malicious_count / total_searches) * 100, 1) if total_searches > 0 else 0
    return {
        "malicious_count": malicious_count,
        "total_searches": total_searches,
        "malicious_pct": malicious_pct,
    }


def _strip_verdict_for_display(summary_line: str) -> str:
    return re.sub(r"\s*\([^)]*\)\s*$", "", (summary_line or "").strip()).strip()


def home(request):
    report = None
    error = None
    auth_prompt = False
    submitted_value = ""
    stats = _get_live_stats()

    if request.method == "POST":
        raw_query = request.POST.get("query", "").strip()
        uploaded_file = request.FILES.get("file")
        submitted_value = raw_query

        if not request.user.is_authenticated:
            auth_prompt = True
            return render(
                request,
                "scanner/home.html",
                {
                    "report": None,
                    "error": None,
                    "auth_prompt": auth_prompt,
                    "submitted_value": submitted_value,
                    **stats,
                },
            )

        if not is_user_allowed_by_limit(request.user):
            error = "User access capacity has been reached. Please contact an administrator."
            return render(
                request,
                "scanner/home.html",
                {
                    "report": None,
                    "error": error,
                    "auth_prompt": False,
                    "submitted_value": submitted_value,
                    **stats,
                },
            )

        if not is_within_minute_limit(request.user):
            error = "You reached your per-minute scan limit. Please wait a moment and try again."
            return render(
                request,
                "scanner/home.html",
                {
                    "report": None,
                    "error": error,
                    "auth_prompt": False,
                    "submitted_value": submitted_value,
                    **stats,
                },
            )

        try:
            target_label = None
            if uploaded_file:
                target_label = uploaded_file.name
                variable1 = scan_file_virustotal(uploaded_file)
                report = summarize_with_ai(variable1)
            elif raw_query:
                normalized_url = _normalize_url(raw_query)
                target_label = raw_query
                variable1 = scan_url_virustotal(normalized_url)
                report = summarize_with_ai(variable1)
            else:
                error = "Please paste a link/URL or upload a file or photo to scan."

            if report and target_label:
                line = build_history_string(target_label, report)
                ScanHistory.objects.create(user=request.user, summary_line=line)
                stats = _get_live_stats()

        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status == 429:
                error = "Too many scan requests right now. Please wait a moment and try again."
            else:
                error = "Could not complete the security scan right now. Please check the link or file and try again."
        except ValueError as exc:
            error = str(exc)
        except Exception:
            error = "Something went wrong while scanning. Please try again."

    return render(
        request,
        "scanner/home.html",
        {
            "report": report,
            "error": error,
            "auth_prompt": auth_prompt,
            "submitted_value": submitted_value,
            **stats,
        },
    )


def signup_view(request):
    if request.user.is_authenticated:
        return redirect("home")

    if not is_signup_open():
        messages.error(request, "New sign-ups are currently full.")
        return redirect("login")

    if request.method == "POST":
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Account created! You can now scan links and files.")
            return redirect("home")
    else:
        form = UserCreationForm()

    return render(request, "scanner/signup.html", {"form": form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect("home")

    if request.method == "POST":
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            return redirect("home")
    else:
        form = AuthenticationForm(request)

    return render(request, "scanner/login.html", {"form": form})


def logout_view(request):
    logout(request)
    return redirect("home")


@login_required(login_url="login")
def history_view(request):
    raw_entries = ScanHistory.objects.filter(user=request.user)
    entries = [
        {"display_target": _strip_verdict_for_display(item.summary_line)}
        for item in raw_entries
    ]
    return render(request, "scanner/history.html", {"entries": entries})


def about(request):
    return render(request, "scanner/about.html")