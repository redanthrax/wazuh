#!/usr/bin/env python3
#
# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

import logging
import sys
from datetime import datetime, timezone
from json import dumps
from os.path import abspath, dirname

from azure.core.exceptions import AzureError, ClientAuthenticationError, HttpResponseError
from azure.data.tables import TableClient
from dateutil.parser import parse

sys.path.insert(0, dirname(dirname(abspath(__file__))))

from azure_utils import (
    DATETIME_MASK,
    offset_to_datetime,
    read_auth_file_single,
    send_message,
)
from db import orm
from db.utils import create_new_row, update_row_object


def start_table(args):
    """Get access and content of an Azure Storage Table via SAS URL."""
    logging.info('Azure Table Storage starting.')

    logging.info('Table: Authenticating.')
    if args.table_sas_url:
        sas_url = args.table_sas_url
        logging.debug('Table: Using inline SAS URL for authentication')
    elif args.table_auth_path:
        logging.debug(f'Table: Using path {args.table_auth_path} for authentication')
        sas_url = read_auth_file_single(auth_path=args.table_auth_path, field='sas_url')
    else:
        logging.error('Table: No parameters have been provided for authentication.')
        sys.exit(1)

    table_name = args.table_name
    if not table_name:
        logging.error('Table: No table name has been provided.')
        sys.exit(1)

    try:
        table_client = TableClient.from_table_url(sas_url)
        logging.info('Table: Authenticated.')
    except (ValueError, AzureError) as e:
        logging.error(f'Table: Error creating the table client: {e}')
        sys.exit(1)

    md5_hash = orm.create_pk(sas_url=sas_url, table_name=table_name)
    offset = args.table_time_offset

    try:
        item = orm.get_row(orm.StorageTable, md5=md5_hash)
        if item is None:
            item = create_new_row(
                table=orm.StorageTable, query=table_name, md5_hash=md5_hash, offset=offset
            )
    except orm.AzureORMError as e:
        logging.error(
            f'Error trying to obtain row object from "{orm.StorageTable.__tablename__}" '
            f'using md5="{md5_hash}": {e}'
        )
        sys.exit(1)

    min_datetime = parse(item.min_processed_date, fuzzy=True)
    max_datetime = parse(item.max_processed_date, fuzzy=True)
    desired_datetime = offset_to_datetime(offset) if offset else max_datetime

    get_table_entities(
        table_client=table_client,
        table_name=table_name,
        md5_hash=md5_hash,
        min_datetime=min_datetime,
        max_datetime=max_datetime,
        desired_datetime=desired_datetime,
        tag=args.table_tag,
        user_query=args.table_query,
        reparse=args.reparse,
    )
    logging.info('Table: End')


def get_table_entities(
    table_client: TableClient,
    table_name: str,
    md5_hash: str,
    min_datetime: datetime,
    max_datetime: datetime,
    desired_datetime: datetime,
    tag: str,
    user_query: str = None,
    reparse: bool = False,
):
    """Query entities from an Azure Storage Table and send them as events.

    Parameters
    ----------
    table_client : TableClient
        Client used to query the table.
    table_name : str
        Name of the table being queried.
    md5_hash : str
        MD5 hash used as primary key for tracking in the database.
    min_datetime : datetime
        Minimum processed datetime from the database.
    max_datetime : datetime
        Maximum processed datetime from the database.
    desired_datetime : datetime
        Datetime threshold for filtering entities.
    tag : str
        Custom tag added to each entity event.
    user_query : str, optional
        User-provided OData filter query.
    reparse : bool
        If True, process all entities regardless of timestamp.
    """
    filter_expression = build_filter_expression(desired_datetime, user_query, reparse)

    try:
        logging.info(f'Table: Querying entities from table "{table_name}".')
        if filter_expression:
            logging.debug(f'Table: Using filter: {filter_expression}')
            entities = table_client.query_entities(filter_expression)
        else:
            logging.debug('Table: No filter applied, listing all entities.')
            entities = table_client.list_entities()
    except ClientAuthenticationError as e:
        logging.error(f'Table: Invalid or expired SAS token: {e}')
        raise e
    except HttpResponseError as e:
        logging.error(f'Table: HTTP error querying table "{table_name}": {e}')
        raise e
    except AzureError as e:
        logging.error(f'Table: Error querying table "{table_name}": {e}')
        raise e

    for entity in entities:
        entity_timestamp = entity.get('Timestamp')
        if entity_timestamp is None:
            logging.warning('Table: Entity without Timestamp property, skipping.')
            continue

        if hasattr(entity_timestamp, 'strftime'):
            if entity_timestamp.tzinfo is None:
                entity_timestamp = entity_timestamp.replace(tzinfo=timezone.utc)
            timestamp_str = entity_timestamp.strftime(DATETIME_MASK)
        else:
            timestamp_str = str(entity_timestamp)
            entity_timestamp = parse(timestamp_str, fuzzy=True)

        if not reparse and (
            entity_timestamp < desired_datetime
            or (min_datetime <= entity_timestamp <= max_datetime)
        ):
            logging.debug(
                f'Table: Skipping entity (PartitionKey={entity.get("PartitionKey")}, '
                f'RowKey={entity.get("RowKey")}) due to being already processed.'
            )
            continue

        event = build_event(entity, tag)
        logging.info('Table: Sending event by socket.')
        send_message(dumps(event))

        update_row_object(
            table=orm.StorageTable,
            md5_hash=md5_hash,
            query=table_name,
            new_min=timestamp_str,
            new_max=timestamp_str,
        )


def build_filter_expression(desired_datetime: datetime, user_query: str = None, reparse: bool = False) -> str:
    """Build an OData filter expression combining time filtering and user query.

    Parameters
    ----------
    desired_datetime : datetime
        Datetime threshold for the time-based filter.
    user_query : str, optional
        User-provided OData filter expression.
    reparse : bool
        If True, skip the time-based filter.

    Returns
    -------
    str
        The combined OData filter expression, or empty string if no filter is needed.
    """
    parts = []
    if not reparse:
        time_str = desired_datetime.strftime(DATETIME_MASK)
        parts.append(f"Timestamp gt datetime'{time_str}'")
    if user_query:
        parts.append(user_query)
    return ' and '.join(parts)


def build_event(entity: dict, tag: str = None) -> dict:
    """Build a Wazuh event dictionary from an Azure Table entity.

    Parameters
    ----------
    entity : dict
        The Azure Table entity.
    tag : str, optional
        Custom tag to add to the event.

    Returns
    -------
    dict
        The event dictionary ready to be serialized and sent.
    """
    event = {}
    for key, value in entity.items():
        if hasattr(value, 'strftime'):
            event[key] = value.strftime(DATETIME_MASK)
        else:
            event[key] = value
    event['azure_tag'] = 'azure-table'
    if tag:
        event['azure_table_tag'] = tag
    return event
