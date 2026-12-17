"""The response floor is outside the worker and never delays limits or public errors."""
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.responses import JSONResponse

from src.routes import auth


@pytest.mark.parametrize(("status", "elapsed", "delay"), [
    (202, 0.015, 0.185), (202, 0.203, 0), (400, 0.002, 0), (429, 0.001, 0), (503, 0.010, 0),
])
@pytest.mark.asyncio
async def test_neutral_floor_is_measured_from_request_start(status, elapsed, delay):
    completed = False

    @auth._neutral_receipt_timing(auth.PUBLIC_RESET_RECEIPT_SECONDS)
    async def result():
        nonlocal completed
        completed = True
        return JSONResponse({"success": status == 202}, status_code=status)

    async def released(seconds):
        assert completed and seconds == pytest.approx(delay)

    with patch.object(auth.time, "perf_counter", side_effect=[0, elapsed]), \
            patch.object(auth.asyncio, "sleep", AsyncMock(side_effect=released)) as slept:
        response = await result()
    assert slept.await_count == int(bool(delay)) and response.status_code == status
    if status == 202:
        assert response.headers["Cache-Control"] == "no-store"
