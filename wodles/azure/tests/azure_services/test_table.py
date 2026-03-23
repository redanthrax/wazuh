#!/usr/bin/env python3
#
# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

import json
import sys
from datetime import datetime, timezone
from os.path import abspath, dirname
from unittest.mock import MagicMock, call, patch

import pytest
from azure.core.exceptions import AzureError, ClientAuthenticationError, HttpResponseError
from dateutil.parser import parse

sys.path.insert(0, dirname(dirname(dirname(abspath(__file__)))))

from azure_services.table import build_event, build_filter_expression, get_table_entities, start_table
from db import orm

PAST_DATE = '2022-01-01T12:00:00.000000Z'
PRESENT_DATE = '2022-06-15T12:00:00.000000Z'
FUTURE_DATE = '2022-12-31T12:00:00.000000Z'


def create_mocked_entity(partition_key: str, row_key: str, timestamp: datetime = None, extra: dict = None):
    """Return a fake table entity dict with standard and optional custom fields.

    Parameters
    ----------
    partition_key : str
        The PartitionKey for the entity.
    row_key : str
        The RowKey for the entity.
    timestamp : datetime, optional
        The Timestamp property. Uses datetime.now(UTC) if not provided.
    extra : dict, optional
        Additional custom properties to include.

    Returns
    -------
    dict
        A fake entity dict.
    """
    ts = (timestamp if timestamp else datetime.now(tz=timezone.utc))
    entity = {
        'PartitionKey': partition_key,
        'RowKey': row_key,
        'Timestamp': ts,
    }
    if extra:
        entity.update(extra)
    return entity


@patch('azure_services.table.get_table_entities')
@patch('azure_services.table.create_new_row')
@patch('azure_services.table.orm.get_row', return_value=None)
@patch('azure_services.table.TableClient')
def test_start_table_sas_url(mock_table_client, mock_get_row, mock_create, mock_get_entities):
    """Test start_table authenticates via inline SAS URL and queries entities."""
    sas_url = 'https://myaccount.table.core.windows.net/mytable?sv=2021&sig=abc'
    args = MagicMock(
        table_sas_url=sas_url,
        table_auth_path=None,
        table_name='mytable',
        table_query=None,
        table_tag='test-tag',
        table_time_offset='1d',
        reparse=False,
    )
    mock_create.return_value = MagicMock(
        min_processed_date=PRESENT_DATE, max_processed_date=PRESENT_DATE
    )
    mock_client_instance = MagicMock()
    mock_table_client.from_table_url.return_value = mock_client_instance

    start_table(args)

    mock_table_client.from_table_url.assert_called_with(sas_url)
    mock_get_row.assert_called_once()
    mock_create.assert_called_once()
    mock_get_entities.assert_called_once()


@patch('azure_services.table.get_table_entities')
@patch('azure_services.table.create_new_row')
@patch('azure_services.table.orm.get_row', return_value=None)
@patch('azure_services.table.TableClient')
@patch('azure_services.table.read_auth_file_single')
def test_start_table_auth_path(mock_read_auth, mock_table_client, mock_get_row, mock_create, mock_get_entities):
    """Test start_table authenticates via auth_path file."""
    sas_url = 'https://myaccount.table.core.windows.net/mytable?sv=2021&sig=abc'
    mock_read_auth.return_value = sas_url
    args = MagicMock(
        table_sas_url=None,
        table_auth_path='/var/ossec/etc/table_auth',
        table_name='mytable',
        table_query=None,
        table_tag=None,
        table_time_offset=None,
        reparse=False,
    )
    mock_create.return_value = MagicMock(
        min_processed_date=PRESENT_DATE, max_processed_date=PRESENT_DATE
    )
    mock_client_instance = MagicMock()
    mock_table_client.from_table_url.return_value = mock_client_instance

    start_table(args)

    mock_read_auth.assert_called_with(auth_path='/var/ossec/etc/table_auth', field='sas_url')
    mock_table_client.from_table_url.assert_called_with(sas_url)
    mock_get_entities.assert_called_once()


@patch('azure_utils.logging.error')
def test_start_table_no_credentials(mock_logging):
    """Test start_table exits if no credentials are provided."""
    args = MagicMock(table_sas_url=None, table_auth_path=None, table_name='mytable')
    with pytest.raises(SystemExit) as err:
        start_table(args)
    assert err.value.code == 1
    mock_logging.assert_called_once()


@patch('azure_utils.logging.error')
def test_start_table_no_table_name(mock_logging):
    """Test start_table exits if no table name is provided."""
    args = MagicMock(
        table_sas_url='https://test.table.core.windows.net/t?sv=2021',
        table_auth_path=None,
        table_name=None,
    )
    with pytest.raises(SystemExit) as err:
        start_table(args)
    assert err.value.code == 1
    mock_logging.assert_called_once()


@patch('azure_services.table.TableClient')
def test_start_table_invalid_sas_url(mock_table_client):
    """Test start_table exits on invalid SAS URL."""
    mock_table_client.from_table_url.side_effect = ValueError('Invalid URL')
    args = MagicMock(
        table_sas_url='not-a-valid-url',
        table_auth_path=None,
        table_name='mytable',
        table_query=None,
        table_tag=None,
        table_time_offset=None,
        reparse=False,
    )
    with pytest.raises(SystemExit) as err:
        start_table(args)
    assert err.value.code == 1


@pytest.mark.parametrize(
    'entity_date, min_date, max_date, desired_date, reparse, should_send',
    [
        (FUTURE_DATE, PAST_DATE, PRESENT_DATE, PRESENT_DATE, False, True),
        (PAST_DATE, PAST_DATE, FUTURE_DATE, FUTURE_DATE, False, False),
        (PRESENT_DATE, PRESENT_DATE, FUTURE_DATE, PAST_DATE, False, False),
        (FUTURE_DATE, FUTURE_DATE, FUTURE_DATE, FUTURE_DATE, True, True),
        (PAST_DATE, PAST_DATE, PRESENT_DATE, FUTURE_DATE, False, False),
    ],
)
@patch('azure_services.table.update_row_object')
@patch('azure_services.table.send_message')
def test_get_table_entities(
    mock_send,
    mock_update,
    entity_date,
    min_date,
    max_date,
    desired_date,
    reparse,
    should_send,
):
    """Test get_table_entities filters entities by timestamp and sends events."""
    entity_dt = parse(entity_date).replace(tzinfo=timezone.utc)
    entities = [
        create_mocked_entity(f'pk_{i}', f'rk_{i}', timestamp=entity_dt, extra={'data': f'value_{i}'})
        for i in range(3)
    ]

    table_client = MagicMock()
    if reparse:
        table_client.list_entities.return_value = iter(entities)
    else:
        table_client.query_entities.return_value = iter(entities)

    get_table_entities(
        table_client=table_client,
        table_name='testtable',
        md5_hash='testhash',
        min_datetime=parse(min_date).replace(tzinfo=timezone.utc),
        max_datetime=parse(max_date).replace(tzinfo=timezone.utc),
        desired_datetime=parse(desired_date).replace(tzinfo=timezone.utc),
        tag='test-tag',
        user_query=None,
        reparse=reparse,
    )

    if should_send:
        assert mock_send.call_count == 3
        assert mock_update.call_count == 3
    else:
        mock_send.assert_not_called()
        mock_update.assert_not_called()


@patch('azure_services.table.send_message')
def test_get_table_entities_skip_no_timestamp(mock_send):
    """Test get_table_entities skips entities without a Timestamp property."""
    entities = [{'PartitionKey': 'pk', 'RowKey': 'rk'}]

    table_client = MagicMock()
    table_client.list_entities.return_value = iter(entities)

    get_table_entities(
        table_client=table_client,
        table_name='testtable',
        md5_hash='testhash',
        min_datetime=parse(PAST_DATE),
        max_datetime=parse(PRESENT_DATE),
        desired_datetime=parse(PAST_DATE),
        tag=None,
        user_query=None,
        reparse=True,
    )

    mock_send.assert_not_called()


@pytest.mark.parametrize(
    'exception',
    [
        ClientAuthenticationError('Invalid SAS'),
        HttpResponseError('Bad request'),
        AzureError('General error'),
    ],
)
def test_get_table_entities_query_error(exception):
    """Test get_table_entities raises on query errors."""
    table_client = MagicMock()
    table_client.query_entities.side_effect = exception

    with pytest.raises(type(exception)):
        get_table_entities(
            table_client=table_client,
            table_name='testtable',
            md5_hash='testhash',
            min_datetime=parse(PAST_DATE),
            max_datetime=parse(PRESENT_DATE),
            desired_datetime=parse(PAST_DATE),
            tag=None,
            user_query=None,
            reparse=False,
        )


@pytest.mark.parametrize(
    'desired_date, user_query, reparse, expected',
    [
        (
            parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
            None,
            False,
            f"Timestamp gt datetime'{PRESENT_DATE}'",
        ),
        (
            parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
            "PartitionKey eq 'logs'",
            False,
            f"Timestamp gt datetime'{PRESENT_DATE}' and PartitionKey eq 'logs'",
        ),
        (
            parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
            "PartitionKey eq 'logs'",
            True,
            "PartitionKey eq 'logs'",
        ),
        (
            parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
            None,
            True,
            '',
        ),
    ],
)
def test_build_filter_expression(desired_date, user_query, reparse, expected):
    """Test build_filter_expression constructs correct OData filters."""
    result = build_filter_expression(desired_date, user_query, reparse)
    assert result == expected


def test_build_event_with_tag():
    """Test build_event adds azure_tag and azure_table_tag."""
    ts = datetime(2022, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    entity = create_mocked_entity('pk1', 'rk1', timestamp=ts, extra={'level': 'Warning'})

    event = build_event(entity, tag='my-tag')

    assert event['azure_tag'] == 'azure-table'
    assert event['azure_table_tag'] == 'my-tag'
    assert event['PartitionKey'] == 'pk1'
    assert event['RowKey'] == 'rk1'
    assert event['level'] == 'Warning'
    assert event['Timestamp'] == ts.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def test_build_event_without_tag():
    """Test build_event omits azure_table_tag when tag is None."""
    ts = datetime(2022, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    entity = create_mocked_entity('pk1', 'rk1', timestamp=ts)

    event = build_event(entity, tag=None)

    assert event['azure_tag'] == 'azure-table'
    assert 'azure_table_tag' not in event


@patch('azure_services.table.update_row_object')
@patch('azure_services.table.send_message')
def test_get_table_entities_with_user_query(mock_send, mock_update):
    """Test get_table_entities passes combined filter to query_entities."""
    entity_dt = parse(FUTURE_DATE).replace(tzinfo=timezone.utc)
    entities = [create_mocked_entity('pk', 'rk', timestamp=entity_dt)]

    table_client = MagicMock()
    table_client.query_entities.return_value = iter(entities)

    get_table_entities(
        table_client=table_client,
        table_name='testtable',
        md5_hash='testhash',
        min_datetime=parse(PAST_DATE).replace(tzinfo=timezone.utc),
        max_datetime=parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
        desired_datetime=parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
        tag=None,
        user_query="PartitionKey eq 'logs'",
        reparse=False,
    )

    call_args = table_client.query_entities.call_args
    filter_str = call_args[0][0]
    assert "Timestamp gt datetime'" in filter_str
    assert "PartitionKey eq 'logs'" in filter_str
    mock_send.assert_called_once()


@patch('azure_services.table.update_row_object')
@patch('azure_services.table.send_message')
def test_get_table_entities_string_timestamp(mock_send, mock_update):
    """Test get_table_entities handles entities where Timestamp is a string."""
    entities = [{
        'PartitionKey': 'pk',
        'RowKey': 'rk',
        'Timestamp': FUTURE_DATE,
    }]

    table_client = MagicMock()
    table_client.query_entities.return_value = iter(entities)

    get_table_entities(
        table_client=table_client,
        table_name='testtable',
        md5_hash='testhash',
        min_datetime=parse(PAST_DATE).replace(tzinfo=timezone.utc),
        max_datetime=parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
        desired_datetime=parse(PRESENT_DATE).replace(tzinfo=timezone.utc),
        tag=None,
        user_query=None,
        reparse=False,
    )

    mock_send.assert_called_once()
    mock_update.assert_called_once()
