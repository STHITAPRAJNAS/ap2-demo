"""Shared fixtures. Each test gets a fresh world with its own keys."""

from __future__ import annotations

import copy

import pytest

from ap2_demo.roles.shopping_agent import Authorization, ShoppingAgent
from ap2_demo.scenarios.human_not_present import TICKET_DROP
from ap2_demo.world import World


@pytest.fixture
def world() -> World:
    return World.build()


@pytest.fixture
def dropped(world: World) -> World:
    """A world where the limited-release inventory has gone on sale."""
    world.catalog.open_sales()
    return world


@pytest.fixture
def agent(dropped: World) -> ShoppingAgent:
    return dropped.agent()


@pytest.fixture
def authorization(agent: ShoppingAgent) -> Authorization:
    """The user has approved open mandates for the ticket drop."""
    return agent.request_authorization(copy.deepcopy(TICKET_DROP))
