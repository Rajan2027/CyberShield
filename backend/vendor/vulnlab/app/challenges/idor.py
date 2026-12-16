"""Challenge 4: Insecure Direct Object Reference (IDOR).

THE BUG: /challenges/idor/orders/<id> fetches an order by its numeric id and shows it to
whoever asks, with no check that the logged-in "session" (simulated here via a cookie,
since this app has no real auth session) actually owns that order. Changing the number
in the URL reveals someone else's data.

THE FIX: always check that the resource belongs to the requesting user
(`Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()`), and return
404 rather than 403 for someone else's resource so you don't even confirm it exists.
"""
from __future__ import annotations

from flask import Blueprint, abort, render_template

from app.db import FLAGS, Order, User, db

bp = Blueprint("idor", __name__, url_prefix="/challenges/idor")

# Pretend "you" are logged in as alice (user id 1). Orders 2 and 3 belong to other people.
SIMULATED_SESSION_USER_ID = 1


@bp.route("/orders/<int:order_id>")
def view_order(order_id: int):
    order = db.session.get(Order, order_id) or abort(404)
    owner = db.session.get(User, order.user_id)
    is_own_order = order.user_id == SIMULATED_SESSION_USER_ID
    flag = FLAGS["idor"] if not is_own_order else None
    return render_template("idor.html", order=order, owner=owner, is_own_order=is_own_order,
                           flag=flag, session_user_id=SIMULATED_SESSION_USER_ID,
                           hint="You're logged in as user 1 (alice), viewing order 1 which "
                                "is hers. Orders are numbered sequentially - try other ids.")
