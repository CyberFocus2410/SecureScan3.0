"""Repository submission, local upload, and discovery endpoints."""
import shutil
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.auth.session_deps import get_optional_authenticated_principal, get_optional_mutation_principal
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import authorize_repository_access
from app.core.config import settings
from app.core.db import get_db
from app.core.assessment_execution import require_static_execution
from app.core.session import get_session_id
from app.core.errors import RepoNotFoundError, SecureScanException, ErrorCode, UnauthorizedSessionError
from app.models.models import RepositoryAccessModel, RepositoryModel
from app.schemas.audit import Repository, RepositoryCreate
from app.services.github_import import parse_and_validate_github_url, validate_branch
from app.services.repo_upload import (
    extract_zip_safely,
    save_uploaded_files,
    sanitize_project_name,
)

router = APIRouter(prefix="/repositories", tags=["Repositories"])


@router.get("", response_model=list[Repository])
def list_repositories(
    organization_id: str | None = None,
    project_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db),
):
    """List repositories scoped to the caller's tenant/project or legacy session."""
    if principal is not None:
        if not organization_id:
            raise HTTPException(status_code=400, detail="organization_id is required for authenticated repository listing.")
        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=Permission.REPOSITORY_READ,
                    organization_id=organization_id,
                    project_id=project_id,
                    resource_type="repository",
                ),
                not_found_on_deny=True,
            )
        except AuthorizationDeniedError as exc:
            raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
        q = db.query(RepositoryModel).filter(RepositoryModel.organization_id == organization_id)
        if project_id:
            q = q.filter(RepositoryModel.project_id == project_id)
        return q.order_by(RepositoryModel.created_at.desc()).offset(offset).limit(limit).all()

    return (
        db.query(RepositoryModel)
        .join(RepositoryAccessModel)
        .filter(
            RepositoryModel.organization_id.is_(None),
            RepositoryAccessModel.session_id == session_id,
        )
        .order_by(RepositoryModel.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.post("", response_model=Repository, status_code=status.HTTP_200_OK)
def create_or_get_repository(
    payload: RepositoryCreate,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """
    Submit a public GitHub repository URL for audit (FR-IMP-01).
    Validates host, path, and scheme strictly before network fetch.
    """
    raw_url = str(payload.github_url)
    owner, repo_name, canonical_url = parse_and_validate_github_url(raw_url)
    branch = validate_branch(payload.branch)

    if principal is not None:
        if not payload.organization_id or not payload.project_id:
            raise HTTPException(status_code=400, detail="organization_id and project_id are required for authenticated repository creation.")
        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=Permission.REPOSITORY_INGEST,
                    organization_id=payload.organization_id,
                    project_id=payload.project_id,
                    resource_type="repository",
                ),
                not_found_on_deny=True,
            )
        except AuthorizationDeniedError as exc:
            raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
        existing = db.query(RepositoryModel).filter(
            RepositoryModel.organization_id == payload.organization_id,
            RepositoryModel.project_id == payload.project_id,
            RepositoryModel.canonical_url == canonical_url,
        ).first()
        if existing:
            return existing
        new_repo = RepositoryModel(
            id=str(uuid.uuid4()),
            organization_id=payload.organization_id,
            project_id=payload.project_id,
            github_owner=owner,
            github_repo=repo_name,
            canonical_url=canonical_url,
            default_branch=branch,
            detected_languages=[],
            detected_frameworks=[],
        )
        db.add(new_repo)
        db.commit()
        db.refresh(new_repo)
        return new_repo

    # Legacy session-scoped flow (organization_id=None, project_id=None)
    existing = db.query(RepositoryModel).join(RepositoryAccessModel).filter(
        RepositoryModel.organization_id.is_(None),
        RepositoryModel.canonical_url == canonical_url,
        RepositoryAccessModel.session_id == session_id,
    ).order_by(RepositoryModel.created_at).first()
    if existing:
        return existing

    new_repo = RepositoryModel(
        id=str(uuid.uuid5(uuid.UUID(session_id), canonical_url)),
        github_owner=owner,
        github_repo=repo_name,
        canonical_url=canonical_url,
        default_branch=branch,
        detected_languages=[],
        detected_frameworks=[]
    )
    try:
        db.add(new_repo)
        db.flush()
        db.add(RepositoryAccessModel(repository_id=new_repo.id, session_id=session_id))
        db.commit()
    except IntegrityError:
        db.rollback()
        grant = db.get(RepositoryAccessModel, (new_repo.id, session_id))
        competing = db.get(RepositoryModel, new_repo.id) if grant else None
        if competing is None or competing.canonical_url != canonical_url:
            raise
        return competing
    db.refresh(new_repo)
    return new_repo


@router.post("/upload", response_model=Repository, status_code=status.HTTP_201_CREATED)
async def upload_repository(
    request: Request,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db),
):
    """
    Upload a local repository as a .zip archive or folder files for static & DPDP scanning.
    Enforces Zip-Slip, symlink, file-count, and size-cap boundaries before staging.
    """
    require_static_execution()
    form = await request.form()
    try:
        single_file = form.get("file")
        multi_files = [item for item in form.getlist("files") if hasattr(item, "read")]
        relative_paths = [str(p) for p in form.getlist("relative_paths")]
        raw_project_name = form.get("project_name")
        project_name = str(raw_project_name) if raw_project_name else None
        raw_org_id = form.get("organization_id")
        raw_proj_id = form.get("project_id")
        organization_id = str(raw_org_id) if raw_org_id else None
        project_id = str(raw_proj_id) if raw_proj_id else None

        if principal is not None:
            if not organization_id or not project_id:
                raise HTTPException(
                    status_code=400,
                    detail="organization_id and project_id are required for authenticated repository upload.",
                )
            try:
                require_authorized(
                    db,
                    AuthorizationRequest(
                        principal=principal,
                        permission=Permission.REPOSITORY_INGEST,
                        organization_id=organization_id,
                        project_id=project_id,
                        resource_type="repository",
                    ),
                    not_found_on_deny=True,
                )
            except AuthorizationDeniedError as exc:
                raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc

        has_single = single_file is not None and hasattr(single_file, "read")
        if not has_single and not multi_files:
            raise SecureScanException(
                code=ErrorCode.ERR_VALIDATION_ERROR,
                message="Please attach a .zip archive or select a repository folder to upload.",
            )

        from app.core.storage_paths import upload_staging_dir

        repo_id = str(uuid.uuid4())
        staged_dir = upload_staging_dir(
            repo_id,
            organization_id=organization_id,
            project_id=project_id,
        )

        try:
            if has_single:
                uf: UploadFile = single_file  # type: ignore[assignment]
                filename = uf.filename or "uploaded-repo.zip"
                if not filename.lower().endswith(".zip"):
                    raise SecureScanException(
                        code=ErrorCode.ERR_VALIDATION_ERROR,
                        message="Archive uploads must be a .zip file.",
                    )
                safe_name = sanitize_project_name(project_name or filename)
                meta = extract_zip_safely(uf.file, staged_dir)
            else:
                entries = []
                for idx, uf in enumerate(multi_files):
                    rel = (
                        relative_paths[idx]
                        if idx < len(relative_paths) and relative_paths[idx]
                        else (getattr(uf, "filename", None) or f"file_{idx}")
                    )
                    content = await uf.read()
                    entries.append((rel, content))

                inferred_name = project_name
                if not inferred_name and entries:
                    first_part = entries[0][0].replace("\\", "/").lstrip("/").split("/")[0]
                    inferred_name = first_part or "uploaded-folder"
                safe_name = sanitize_project_name(inferred_name)
                meta = save_uploaded_files(entries, staged_dir)
        except Exception:
            shutil.rmtree(staged_dir, ignore_errors=True)
            raise
    finally:
        await form.close()

    new_repo = RepositoryModel(
        id=repo_id,
        organization_id=organization_id,
        project_id=project_id,
        github_owner="local-upload",
        github_repo=safe_name,
        canonical_url=f"upload://local/{repo_id}/{safe_name}",
        default_branch="uploaded",
        last_commit_sha=meta["content_sha"],
        detected_languages=meta["languages"],
        detected_frameworks=meta["frameworks"],
    )
    db.add(new_repo)
    if principal is None:
        db.flush()
        db.add(RepositoryAccessModel(repository_id=new_repo.id, session_id=session_id))
    db.commit()
    db.refresh(new_repo)
    return new_repo


@router.get("/{repo_id}", response_model=Repository)
def get_repository(
    repo_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve repository metadata and detected frameworks."""
    return authorize_repository_access(
        db,
        repo_id=repo_id,
        principal=principal,
        session_id=session_id,
        permission=Permission.REPOSITORY_READ,
    )

