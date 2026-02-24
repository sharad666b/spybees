from uuid import uuid4, UUID
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, status, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from schemas import (
    CredentialCreateRequest,
    CredentialResponse,
    CredentialListResponse,
    ErrorResponse,
)
from database import get_session
from models import CredentialModel
from crypto import encrypt_secret

router = APIRouter(prefix="/api/v1/credentials", tags=["credentials"])


@router.post(
    "",
    response_model=CredentialResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorResponse},
        500: {"model": ErrorResponse},
    },
)
async def create_credential(
    request: CredentialCreateRequest,
    session: AsyncSession = Depends(get_session),
) -> CredentialResponse:
    credential_id = uuid4()
    created_at = datetime.now(timezone.utc)

    try:
        encrypted_secret = encrypt_secret(request.secret)
    except RuntimeError as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Encryption configuration error",
        )

    credential = CredentialModel(
        credential_id=credential_id,
        name=request.name,
        type=request.type.value,
        username=request.username,
        secret_encrypted=encrypted_secret,
        scope=request.scope,
        created_at=created_at,
    )
    session.add(credential)
    await session.flush()

    return CredentialResponse(
        credential_id=credential_id,
        name=request.name,
        type=request.type,
        username=request.username,
        scope=request.scope,
        created_at=created_at,
    )


@router.get(
    "",
    response_model=CredentialListResponse,
    responses={
        500: {"model": ErrorResponse},
    },
)
async def list_credentials(
    session: AsyncSession = Depends(get_session),
) -> CredentialListResponse:
    result = await session.execute(
        select(CredentialModel).order_by(CredentialModel.created_at.desc())
    )
    credentials = result.scalars().all()

    count_result = await session.execute(select(func.count(CredentialModel.credential_id)))
    total = count_result.scalar() or 0

    return CredentialListResponse(
        credentials=[
            CredentialResponse(
                credential_id=cred.credential_id,
                name=cred.name,
                type=cred.type,
                username=cred.username,
                scope=cred.scope,
                created_at=cred.created_at,
            )
            for cred in credentials
        ],
        total=total,
    )


@router.delete(
    "/{credential_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def delete_credential(
    credential_id: str,
    session: AsyncSession = Depends(get_session),
) -> None:
    try:
        cred_uuid = UUID(credential_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid credential_id format: {credential_id}",
        )

    result = await session.execute(
        select(CredentialModel).where(CredentialModel.credential_id == cred_uuid)
    )
    credential = result.scalar_one_or_none()

    if not credential:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Credential {credential_id} not found",
        )

    await session.delete(credential)
    return None
