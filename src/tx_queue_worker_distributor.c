#include "internal/internal.h"
#include "swift_net.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

void copy_into_free_node(struct TxQueue* const queue, uint16_t* const index, const struct TxQueueNode* const src) {
    _Atomic(uint64_t)* used_bitmap;
    uint64_t loaded_used_bitmap;
    uint64_t rev_bitmap;
    uint16_t index_offset;
    uint8_t bit_offset;

    used_bitmap = queue->used_bitmap;
    index_offset = 0;

find:
    if(index_offset >= TX_QUEUE_NODES + 63 / 64) return;
    loaded_used_bitmap = atomic_load_explicit(used_bitmap, memory_order_acquire);
    if(loaded_used_bitmap == UINT64_MAX) {used_bitmap++; index_offset+=64; goto find;};
    if(loaded_used_bitmap == 0x00) {*index = index_offset; bit_offset = 0; goto proceed;}
    rev_bitmap = ~(loaded_used_bitmap);
    bit_offset = (uint8_t)__builtin_ctzll(rev_bitmap);
    *index = bit_offset + index_offset;

proceed:
    memcpy(&queue->nodes[*index], src, sizeof(*src));
    atomic_fetch_or_explicit(used_bitmap, UINT64_C(1) << bit_offset, memory_order_release);
}

void remove_node(struct TxQueueNode* const node) {
    uint16_t byte_offset_x8;
    uint8_t bit;

    byte_offset_x8 = node->node_index / 64;
    bit = node->node_index % 64;

    atomic_fetch_and(tx_queue_worker_distributor.workers[node->worker_index].queue.used_bitmap + byte_offset_x8, ~(UINT64_C(1) << bit)); // mark as unused (don't clean data)
    tx_queue_worker_distributor.workers[node->worker_index].queue.size--;
}

void append_node_to_worker(struct TxQueueNode* const node) {
    //uint32_t avg_packet_len;
    struct TxQueueWorker* current_worker;

    //avg_packet_len = tx_queue_worker_distributor.total_packet_len / TX_QUEUE_WORKERS;

    for (uint16_t i = 0; i < TX_QUEUE_WORKERS; ){//i++) {
        current_worker = &tx_queue_worker_distributor.workers[i];

        if (true) {//current_worker->packet_len_processing <= avg_packet_len && current_worker->queue.capacity != current_worker->queue.size) {
            node->worker_index = i;
            copy_into_free_node(&current_worker->queue, &node->node_index, node);
            current_worker->queue.size++;

            return;
        }
    }
}

void tx_queue_close_connection(struct TxQueueConnection* const connection) {
    connection->closed_connection = 1;
    if(connection->num_packets_sending == 0) connection->connection_allocated = 0;
}

struct TxQueueConnection* tx_queue_append_connection(struct SwiftNetNetworkData* const network_data) {
    struct TxQueueConnection* free_connection;

    free_connection = NULL;

    // find unallocated connection
    for (uint32_t i = 0; i < SIZEOF_FIELD(struct TxQueueWorkerDistributor, connections) / sizeof(struct TxQueueConnection); i++) {
        if (tx_queue_worker_distributor.connections[i].connection_allocated == 0) {free_connection = &tx_queue_worker_distributor.connections[i]; break;}
    }

    if (unlikely(free_connection == NULL)) {
        PRINT_ERROR("Tx queue connections full\n");
        exit(EXIT_FAILURE);
    }

    *free_connection = (struct TxQueueConnection){
        .connection_allocated = 1,
        .closed_connection = 0,
        .num_packets_sending = 0,
        .network_data = *network_data
    };

    return free_connection;
}

void start_workers() {
    struct TxQueueWorker* current_worker;

    for(uint32_t i = 0; i < TX_QUEUE_WORKERS; i++) {
        current_worker = &tx_queue_worker_distributor.workers[i];

        current_worker->packet_len_processing = 0;

        current_worker->queue.capacity = TX_QUEUE_NODES;

        current_worker->queue.nodes = malloc(sizeof(struct TxQueueNode) * TX_QUEUE_NODES);
        if(unlikely(current_worker->queue.nodes == NULL)) exit(EXIT_FAILURE);

        current_worker->queue.used_bitmap = calloc(TX_QUEUE_NODES + 63 / 64, sizeof(_Atomic(uint64_t)));
        if(unlikely(current_worker->queue.used_bitmap == NULL)) exit(EXIT_FAILURE);

        pthread_create(&tx_queue_worker_distributor.workers[i].thread, NULL, tx_queue_process, &tx_queue_worker_distributor.workers[i]);
    }
}

void join_workers() {

}

