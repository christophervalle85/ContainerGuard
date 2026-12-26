"""Shared limits for paginated lists."""

from typing import Annotated

from fastapi import Query

# PostgreSQL rejects an offset outside its integer range, so refuse it as invalid input.
PageOffset = Annotated[int, Query(ge=0, le=2_147_483_647)]
