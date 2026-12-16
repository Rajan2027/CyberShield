"""Lesson endpoints and progress. In a class, the organization is the class: owners and admins are instructors."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, Integer, String, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from backend import lessons
from backend.control_plane import identity as ident
from backend.control_plane.identity import Base, Membership, User, get_db, require_role

_LEARNER = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


class LessonProgress(Base):
    __tablename__ = "cs_lesson_progress"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    lesson_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


router = APIRouter(prefix="/api", tags=["lessons"])


def _learner(request: Request, learner: str | None) -> tuple[str, str | None]:
    """(id used to build the exercise, user id if signed in). Signed-in users always use their account id."""
    user_id, _org = ident.actor_from_request(request)
    if user_id:
        return user_id, user_id
    if learner and _LEARNER.fullmatch(learner):
        return learner, None
    raise HTTPException(400, "A learner id is required when you are not signed in (8 to 64 letters, digits, - or _)")


def _lesson(lesson_id: str) -> lessons.Lesson:
    item = lessons.BY_ID.get(lesson_id)
    if item is None:
        raise HTTPException(404, "Lesson not found")
    return item


def _exercise(item: lessons.Lesson, learner_key: str) -> lessons.Exercise:
    return item.build(lessons.rng_for(ident.SECRET, learner_key, item.id))


def _summary(item: lessons.Lesson, done: bool) -> dict:
    return {"id": item.id, "module": item.module, "module_title": item.module_title, "title": item.title,
            "minutes": item.minutes, "level": item.level, "objective": item.objective, "done": done}


@router.get("/lessons")
def list_lessons(request: Request, db: Session = Depends(get_db)):
    user_id, _org = ident.actor_from_request(request)
    done: set[str] = set()
    if user_id:
        done = {r.lesson_id for r in db.scalars(select(LessonProgress).where(
            LessonProgress.user_id == user_id, LessonProgress.completed_at.is_not(None)))}
    return {"lessons": [_summary(item, item.id in done) for item in lessons.LESSONS], "signed_in": bool(user_id)}


@router.get("/lessons/{lesson_id}")
def get_lesson(lesson_id: str, request: Request, learner: str | None = None):
    item = _lesson(lesson_id)
    key, _user = _learner(request, learner)
    ex = _exercise(item, key)
    return {**_summary(item, False), "steps": item.steps, "hint_count": len(item.hints),
            "exercise": {"prompt": ex.prompt, "kind": ex.kind, "choices": ex.choices, "shown": ex.shown}}


class HintBody(BaseModel):
    number: int = Field(ge=1, le=10)


@router.post("/lessons/{lesson_id}/hint")
def get_hint(lesson_id: str, body: HintBody):
    item = _lesson(lesson_id)
    if body.number > len(item.hints):
        raise HTTPException(404, "No more hints")
    return {"number": body.number, "hint": item.hints[body.number - 1], "remaining": len(item.hints) - body.number}


class CheckBody(BaseModel):
    answer: str = Field(max_length=200)
    learner: str | None = None


@router.post("/lessons/{lesson_id}/check")
def check_answer(lesson_id: str, body: CheckBody, request: Request, db: Session = Depends(get_db)):
    item = _lesson(lesson_id)
    key, user_id = _learner(request, body.learner)
    ex = _exercise(item, key)
    ok = bool(body.answer.strip()) and ex.check(body.answer)
    if user_id:
        row = db.get(LessonProgress, (user_id, item.id))
        if row is None:
            row = LessonProgress(user_id=user_id, lesson_id=item.id, attempts=0)
            db.add(row)
        row.attempts = (row.attempts or 0) + 1
        if ok and row.completed_at is None:
            row.completed_at = datetime.now(timezone.utc)
            first_org = db.scalar(select(Membership.organization_id).where(Membership.user_id == user_id)
                                  .order_by(Membership.created_at).limit(1))
            ident._audit(db, "learning.lesson_completed", user_id, first_org, request, "lesson", item.id)
        db.commit()
    if not ok:
        return {"correct": False, "message": "Not quite. Check your work, or ask for a hint."}
    return {"correct": True, "message": "Correct.", "solution": ex.solution}


@router.get("/organizations/{organization_id}/lessons/progress")
def class_progress(organization_id: str, context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    """For instructors: every member of the class and which lessons they have finished."""
    _actor, org, _membership = context
    rows = db.execute(select(Membership, User).join(User, User.id == Membership.user_id)
                      .where(Membership.organization_id == org.id).order_by(User.display_name)).all()
    ids = [m.user_id for m, _u in rows]
    progress = db.scalars(select(LessonProgress).where(LessonProgress.user_id.in_(ids))).all() if ids else []
    by_user: dict[str, list[LessonProgress]] = {}
    for p in progress:
        by_user.setdefault(p.user_id, []).append(p)
    learners = []
    for member, user in rows:
        mine = by_user.get(user.id, [])
        learners.append({"user_id": user.id, "name": user.display_name, "email": user.email, "role": member.role,
                         "done": sorted(p.lesson_id for p in mine if p.completed_at is not None),
                         "attempts": sum(p.attempts or 0 for p in mine)})
    return {"lessons": [{"id": item.id, "title": item.title} for item in lessons.LESSONS], "learners": learners}
