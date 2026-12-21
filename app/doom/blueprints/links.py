"""Documentation links on an Item or a Location.

One pair of routes for both owner types, keyed by ``<node_type>/<node_id>`` the way
photos (``files``), labels and NFC tags already are, instead of a copy per type.
``nodes.get_node_or_404`` resolves the kind and the id through ``get_owned_or_404``,
so another account's node, or a link id that belongs to another node, is the same
404 as one that does not exist (T-18).

A link is stored and rendered, never fetched (T-25); ``nodes.add_link`` holds that
rule and the ``SafeUrl`` check lives on ``DocLinkForm``.
"""

from __future__ import annotations

import uuid

from flask import Blueprint, redirect
from flask_login import login_required

from .. import nodes

bp = Blueprint("links", __name__, url_prefix="/links")


@bp.route("/<node_type>/<uuid:node_id>", methods=["POST"])
@login_required
def add(node_type: str, node_id: uuid.UUID):
    node = nodes.get_node_or_404(node_type, node_id)
    nodes.add_link(node)
    return redirect(nodes.detail_url(node_type, node.id))


@bp.route("/<node_type>/<uuid:node_id>/<uuid:link_id>/delete", methods=["POST"])
@login_required
def delete(node_type: str, node_id: uuid.UUID, link_id: uuid.UUID):
    node = nodes.get_node_or_404(node_type, node_id)
    nodes.remove_link(node, link_id)
    return redirect(nodes.detail_url(node_type, node.id))
