"""The workshop: what was reported again and again. It only shows, so there is nothing to send to it."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from .workshop_view import workshop_page

router = APIRouter()


@router.get("/workshop")
async def workshop(request: Request) -> Response:
    return await workshop_page(request)
