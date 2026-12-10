#include "internal/networking.h"
#include "swift_net.h"
#include <pcap/dlt.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <sys/_endian.h>
#include <sys/types.h>
#include <unistd.h>
#include "internal/internal.h"

#if defined(__APPLE__) || defined(__linux__)
#include <netdb.h>
#include <net/ethernet.h>
#include <time.h>
#include <stdio.h>
#endif

PCAP_ONLY static inline ALWAYS_INLINE void prepare_packet_for_send(uint8_t* const dest_hdr_location, uint8_t* const temp_data_buffer, uint8_t* const prepend_buffer, const uint32_t data_exchange_size, const struct SwiftNetNetworkData* const network_data, const uint32_t chunk_index) {
   if(temp_data_buffer != NULL) memcpy(temp_data_buffer, dest_hdr_location, data_exchange_size);

    memcpy(dest_hdr_location, prepend_buffer, data_exchange_size);

    memcpy(CHUNK_METADATA_LOCATION(dest_hdr_location, network_data) + offsetof(struct SwiftNetChunkMetadata, chunk_index), &chunk_index, SIZEOF_FIELD(struct SwiftNetChunkMetadata, chunk_index));
    
    memset(CHUNK_METADATA_LOCATION(dest_hdr_location, network_data) + offsetof(struct SwiftNetChunkMetadata, checksum), 0x00, SIZEOF_FIELD(struct SwiftNetChunkMetadata, checksum));
}

PCAP_ONLY static inline ALWAYS_INLINE uint32_t calculate_pcap_offset(const uint32_t chunk_index, const uint32_t mtu) {
    return (chunk_index == 0 ? 0 : ((chunk_index-1) * (mtu - PACKET_HEADER_SIZE)) + mtu - PACKET_HEADER_SIZE - sizeof(struct SwiftNetPacketMetadata));
}

DPDK_ONLY static inline ALWAYS_INLINE uint32_t calculate_dpdk_offset(const uint32_t chunk_index, const uint32_t mtu) {
    return (chunk_index == 0 ? 0 : ((chunk_index-1) * (mtu - PACKET_HEADER_SIZE)) + mtu - PACKET_HEADER_SIZE - sizeof(struct SwiftNetPacketMetadata));
}

PCAP_ONLY static inline ALWAYS_INLINE uint8_t calculate_exchange_size(const uint8_t prepend_size, const uint32_t chunk_index) {
    return prepend_size + PACKET_HEADER_SIZE + (chunk_index == 0 ? sizeof(struct SwiftNetPacketMetadata) : 0);
}

PCAP_ONLY static inline ALWAYS_INLINE void cleanup_sent_packet(uint8_t* const dest_hdr_location, uint8_t* const temp_data_buffer, const uint32_t data_exchange_size) {
    memcpy(dest_hdr_location, temp_data_buffer, data_exchange_size);
}

__deprecated MAYBE_UNUSED static inline enum RequestLostPacketsReturnType request_lost_packets_bitarray(const struct SwiftNetNetworkData* restrict const network_data, struct SwiftNetPacketSending* const packet_sending 
#ifdef SWIFT_NET_BACKEND_DPDK
    , struct rte_mbuf* restrict const raw_data_internal_mem_buf
#elif defined(SWIFT_NET_BACKEND_PCAP)
    , const uint8_t* restrict const raw_data
#endif 
        ) {
    uint8_t times_checked;
    enum SwiftNetPacketSendingUpdated status;

request_lost_packets:
    if(check_debug_flag(SWIFTNET_DEBUG_LOST_PACKETS)) {
        send_debug_message("Requested list of lost packets: {\"packet_id\": %d}\n", htons(packet_sending->packet_id));
    }

   SWIFTNET_SEND_INTERNAL_PACKET(network_data, raw_data, 0, true, goto failed);

    for(times_checked = 0; times_checked < 0xFF; times_checked++) {
        status = atomic_load_explicit(&packet_sending->updated, memory_order_acquire);

        switch (status) {
            case NO_UPDATE:
                break;
            case UPDATED_LOST_CHUNKS:
                atomic_store_explicit(&packet_sending->updated, NO_UPDATE, memory_order_release);
                return REQUEST_LOST_PACKETS_RETURN_UPDATED_BIT_ARRAY;
            case SUCCESSFULLY_RECEIVED:
                atomic_store_explicit(&packet_sending->updated, NO_UPDATE, memory_order_release);

                return REQUEST_LOST_PACKETS_RETURN_COMPLETED_PACKET;
        }

        usleep(1000);
    }

    goto request_lost_packets;

failed:
    return 0xFF;
}

/*
static inline ALWAYS_INLINE void handle_lost_packets(
    struct SwiftNetPacketSending* const packet_sending,
    const struct SwiftNetPacketBuffer* restrict const packet, 
    const struct SwiftNetEtherHeader eth_hdr,
    const struct in_addr* restrict const destination_address,
    const uint16_t source_port,
    const uint16_t destination_port,
    struct SwiftNetHashMap* const packets_sending,
    const struct SwiftNetNetworkData* restrict const network_data,
    const uint32_t packet_length,
    struct SwiftNetPacketMetadata* const packet_metadata,
    PCAP_ONLY const uint16_t mtu
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , PCAP_ONLY const uint8_t packet_type
    #endif
) {
    uint8_t prepend_size = GET_PREPEND_SIZE(network_data);
    uint32_t chunk_amount;
    struct SwiftNetPortInfo port_info;
    struct SwiftNetIp request_lost_packets_ip_header;
    struct SwiftNetChunkMetadata request_chunk_metadata;
    struct SwiftNetPacketMetadata request_packet_metadata;
    enum RequestLostPacketsReturnType request_lost_packets_bitarray_response;

    DPDK_ONLY struct rte_mbuf* restrict current_buf;
    DPDK_ONLY uint8_t* buf_data;

    PCAP_ONLY struct SwiftNetIp resend_chunk_ip_header;
    PCAP_ONLY struct SwiftNetChunkMetadata resend_chunk_metadata;
    PCAP_ONLY uint8_t temp_data_buffer[prepend_size + PACKET_HEADER_SIZE + sizeof(struct SwiftNetPacketMetadata)];

    chunk_amount = packet_metadata->chunk_amount;

    port_info = (struct SwiftNetPortInfo){
        .source_port = source_port,
        .destination_port = destination_port
    };

    request_lost_packets_ip_header = construct_ip_header(*destination_address, PACKET_HEADER_SIZE + sizeof(struct SwiftNetPacketMetadata), packet_sending->packet_id);

    request_chunk_metadata = construct_chunk_metadata(
        SEND_LOST_PACKETS_REQUEST,
        0,
        port_info
    );

    request_packet_metadata = construct_packet_metadata(0, 1);

    HANDLE_PACKET_CONSTRUCTION(&request_lost_packets_ip_header, &request_chunk_metadata, &request_packet_metadata, network_data, &eth_hdr, 0, request_lost_packets_buffer);

    HANDLE_CHECKSUM(request_lost_packets_buffer, 0, network_data, true);
 
    #ifdef SWIFT_NET_BACKEND_PCAP
    resend_chunk_metadata = construct_chunk_metadata(
        #ifndef SWIFT_NET_DISABLE_REQUESTS
        packet_type,
        #else
        MESSAGE,
        #endif
        0,
        port_info
    );

    resend_chunk_ip_header = construct_ip_header(*destination_address, mtu, packet_sending->packet_id);

    HANDLE_PACKET_CONSTRUCTION(&resend_chunk_ip_header, &resend_chunk_metadata, packet_metadata, network_data, &eth_hdr, 0, prepend_buffer);
    
    #elif defined(SWIFT_NET_BACKEND_DPDK)
    #endif

    while(1) {
        uint32_t i;
        uint32_t lost_chunk_index;
        uint32_t current_offset;
        uint32_t chunk_data_size;
        struct PacketSendingKey packet_sending_key;

        PCAP_ONLY uint32_t exchange_size;
        PCAP_ONLY uint8_t* restrict current_buffer_header_ptr;

        chunk_data_size = mtu - PACKET_HEADER_SIZE;

        request_lost_packets_bitarray_response = request_lost_packets_bitarray(network_data, packet_sending
            #ifdef SWIFT_NET_BACKEND_DPDK
                , request_lost_packets_buffer_internal_mem_buf
            #elif defined(SWIFT_NET_BACKEND_PCAP)
                , request_lost_packets_buffer
            #endif
        );

        LOCK_ATOMIC_DATA_TYPE(&packets_sending->atomic_lock);

        switch (request_lost_packets_bitarray_response) {
            case REQUEST_LOST_PACKETS_RETURN_UPDATED_BIT_ARRAY:
                break;
            case REQUEST_LOST_PACKETS_RETURN_COMPLETED_PACKET:
                packet_sending_key = (struct PacketSendingKey){.packet_id = packet_sending->packet_id};

                free((void*)packet_sending->lost_chunks);

                hashmap_remove(&packet_sending_key, sizeof(struct PacketSendingKey), packets_sending);

                UNLOCK_ATOMIC_DATA_TYPE(&packets_sending->atomic_lock);

                allocator_free(&packet_sending_memory_allocator, packet_sending);

                return;
        }
    
        #ifdef SWIFT_NET_BACKEND_PCAP
        for(i = 0; i < packet_sending->lost_chunks_size; i++) {
            lost_chunk_index = packet_sending->lost_chunks[i];

            current_offset = calculate_pcap_offset(lost_chunk_index, mtu);

            exchange_size = calculate_exchange_size(prepend_size, lost_chunk_index);

            current_buffer_header_ptr = packet->packet_data_start + current_offset - exchange_size;

            if (check_debug_flag(SWIFTNET_DEBUG_LOST_PACKETS) == true) {
                send_debug_message("Packet lost: {\"packet_id\": %d, \"chunk index\": %d}\n", packet_sending->packet_id, lost_chunk_index);
            }
    
            prepare_packet_for_send(current_buffer_header_ptr, temp_data_buffer, prepend_buffer, exchange_size, network_data, lost_chunk_index);

            // CONTINUE
            // ADD ALL CONDITIONS
            if(unlikely(lost_chunk_index == chunk_amount - 1)) {
                uint16_t bytes_to_complete;
                uint16_t new_ip_len;


                bytes_to_complete = (uint16_t)(packet_length - current_offset);

                new_ip_len = htons(bytes_to_complete + PACKET_HEADER_SIZE);
                memcpy(current_buffer_header_ptr + offsetof(struct SwiftNetIp, ip_len), &new_ip_len, SIZEOF_FIELD(struct SwiftNetIp, ip_len));
                
                HANDLE_CHECKSUM(current_buffer_header_ptr, bytes_to_complete, network_data, false);
    
                SWIFTNET_SEND_PACKET(network_data, current_buffer_header_ptr, bytes_to_complete, false);

                memcpy(current_buffer_header_ptr + offsetof(struct SwiftNetIp, ip_len), &mtu, SIZEOF_FIELD(struct SwiftNetIp, ip_len));
            } else {
                bool send_packet_metadata;

                send_packet_metadata = lost_chunk_index == 0;

                HANDLE_CHECKSUM(current_buffer_header_ptr, chunk_data_size, network_data, send_packet_metadata);

                SWIFTNET_SEND_PACKET(network_data, current_buffer_header_ptr, chunk_data_size, send_packet_metadata);
            }

            memcpy(current_buffer_header_ptr, temp_data_buffer, exchange_size);
        }
        #elif defined(SWIFT_NET_BACKEND_DPDK)
        for(i = 0; i < packet_sending->lost_chunks_size; i++) {
            lost_chunk_index = packet_sending->lost_chunks[i];

            current_buf = packet->dpdk_buffers[lost_chunk_index];
            buf_data = rte_pktmbuf_mtod(current_buf, uint8_t*);;

            current_offset = calculate_dpdk_offset(lost_chunk_index, mtu);

            if (check_debug_flag(SWIFTNET_DEBUG_LOST_PACKETS) == true) {
                send_debug_message("Packet lost: {\"packet_id\": %d, \"chunk index\": %d}\n", packet_sending->packet_id, lost_chunk_index);
            }
    
            memset(CHUNK_METADATA_LOCATION(buf_data, network_data) + offsetof(struct SwiftNetChunkMetadata, checksum), 0x00, SIZEOF_FIELD(struct SwiftNetChunkMetadata, checksum));
            
            if(lost_chunk_index + 1 == chunk_amount) {
                uint16_t bytes_to_complete;
                uint16_t data_complete_size;
                uint16_t new_ip_len;
                uint16_t old_len;


                data_complete_size = (uint16_t)(packet_length - current_offset);
                bytes_to_complete = (uint16_t)(data_complete_size + PACKET_HEADER_SIZE + sizeof(struct ether_header));
                
                old_len = current_buf->data_len;

                current_buf->data_len = bytes_to_complete;
                current_buf->pkt_len = bytes_to_complete;

                new_ip_len = htons(bytes_to_complete);
                memcpy(IP_HEADER_LOCATION(buf_data, network_data) + offsetof(struct SwiftNetIp, ip_len), &new_ip_len, SIZEOF_FIELD(struct SwiftNetIp, ip_len));
                
                HANDLE_CHECKSUM(buf_data, data_complete_size, network_data, false);
    
                SWIFTNET_SEND_PACKET(network_data, current_buf, data_complete_size, false);

                current_buf->data_len = old_len;
                current_buf->pkt_len = old_len;
            } else {
                bool send_packet_metadata;

                send_packet_metadata = lost_chunk_index == 0;

                HANDLE_CHECKSUM(buf_data, chunk_data_size, network_data, send_packet_metadata);

                SWIFTNET_SEND_PACKET(network_data, current_buf, chunk_data_size, send_packet_metadata);
            }
        }
        #endif

        UNLOCK_ATOMIC_DATA_TYPE(&packets_sending->atomic_lock);
    }

    FREE_PACKET_CONSTRUCTION(request_lost_packets_buffer, network_data);

    #ifdef SWIFT_NET_BACKEND_PCAP
    FREE_PACKET_CONSTRUCTION(prepend_buffer, network_data);
    #endif
}*/

void* tx_queue_process(void* const worker) {
    struct TxQueueWorker* tx_queue_worker;
    struct TxQueueNode* current_tx_queue_node;
    uint64_t used_bitmap;
    _Atomic(uint64_t)* used_bitmap_cur_pos;
    uint8_t free_index;
    uint16_t offset_x64;
    uint32_t words;

    // variables for processing
    enum SwiftNetPacketSendingUpdated status;
    uint16_t bytes_to_send;
    uint16_t bytes_to_send_net_order;
    uint32_t last_packet_off;
    struct timeval tv;
    PCAP_ONLY uint8_t data_exchange_size;
    PCAP_ONLY uint8_t* buffer_header_location;
    uint16_t bulk_index;


    tx_queue_worker = worker;
    words = (tx_queue_worker->queue.capacity + 63) / 64;

reset_state:
    used_bitmap_cur_pos = tx_queue_worker->queue.used_bitmap;
    offset_x64 = 0;

    goto load_used_bitmap;

advance_pos:
    if (used_bitmap_cur_pos + 1 >= tx_queue_worker->queue.used_bitmap + words) goto reset_state;
    used_bitmap_cur_pos++;
    offset_x64 = (uint16_t)(used_bitmap_cur_pos - tx_queue_worker->queue.used_bitmap);

load_used_bitmap:
    used_bitmap = atomic_load_explicit(used_bitmap_cur_pos, memory_order_acquire);

    if(unlikely(atomic_load_explicit(&tx_queue_worker_distributor.stop_workers, memory_order_acquire) == true)) goto exit_thread;

get_node:
    if (used_bitmap == 0x00) goto advance_pos;

    free_index = (uint8_t)__builtin_ctzll(used_bitmap);

    used_bitmap &= ~(UINT64_C(1) << free_index);

    current_tx_queue_node = &tx_queue_worker->queue.nodes[(offset_x64 * 64) + free_index];
    bulk_index = 0;

check_path:
    if(current_tx_queue_node->tx_queue_connection->closed_connection == 1) goto drop_packet;
    if(current_tx_queue_node->sending_lost_chunks) {if(current_tx_queue_node->processing_lost_chunks == 1) goto process_lost_chunks; else goto check_lost_chunks;};
    if(current_tx_queue_node->current_chunk_index + 1 == current_tx_queue_node->chunk_amount) goto send_last_chunk;

send_chunk:
    data_exchange_size = calculate_exchange_size(current_tx_queue_node->prepend_size, current_tx_queue_node->current_chunk_index);

    buffer_header_location = current_tx_queue_node->current_chunk_index == 0 ? current_tx_queue_node->packet->packet_data_start - data_exchange_size : current_tx_queue_node->packet->packet_data_start + (((current_tx_queue_node->current_chunk_index-1) * (current_tx_queue_node->chunk_data_size)) + current_tx_queue_node->chunk_data_size - sizeof(struct SwiftNetPacketMetadata)) - data_exchange_size;

    prepare_packet_for_send(buffer_header_location, current_tx_queue_node->temp_data_buffer, current_tx_queue_node->prepend_buffer, data_exchange_size, &current_tx_queue_node->network_data, current_tx_queue_node->current_chunk_index);

    HANDLE_CHECKSUM(buffer_header_location, current_tx_queue_node->chunk_data_size - (current_tx_queue_node->current_chunk_index == 0 ? sizeof(struct SwiftNetPacketMetadata) : 0), &current_tx_queue_node->network_data, current_tx_queue_node->current_chunk_index == 0);

    SWIFTNET_SEND_PACKET(&current_tx_queue_node->network_data, buffer_header_location, current_tx_queue_node->chunk_data_size - (current_tx_queue_node->current_chunk_index == 0 ? sizeof(struct SwiftNetPacketMetadata) : 0), current_tx_queue_node->current_chunk_index == 0, goto drop_packet);

    cleanup_sent_packet(buffer_header_location, current_tx_queue_node->temp_data_buffer, data_exchange_size);

    current_tx_queue_node->current_chunk_index++;
    bulk_index++;
    if(bulk_index < 16) goto check_path;

    goto get_node;

send_last_chunk:
    data_exchange_size = current_tx_queue_node->current_chunk_index == 0 ? current_tx_queue_node->prepend_size + PACKET_HEADER_SIZE + sizeof(struct SwiftNetPacketMetadata) : current_tx_queue_node->prepend_size + PACKET_HEADER_SIZE;
    last_packet_off = calculate_pcap_offset(current_tx_queue_node->current_chunk_index, current_tx_queue_node->mtu);
    buffer_header_location = (current_tx_queue_node->packet->packet_data_start + last_packet_off) - data_exchange_size;

    bytes_to_send = (uint16_t)(current_tx_queue_node->packet_length - last_packet_off + data_exchange_size);

    bytes_to_send_net_order = htons(bytes_to_send - current_tx_queue_node->prepend_size);

    prepare_packet_for_send(buffer_header_location, current_tx_queue_node->temp_data_buffer, current_tx_queue_node->prepend_buffer, data_exchange_size, &current_tx_queue_node->network_data, current_tx_queue_node->current_chunk_index);

    memcpy(IP_HEADER_LOCATION(buffer_header_location, &current_tx_queue_node->network_data) + offsetof(struct SwiftNetIp, ip_len), &bytes_to_send_net_order, SIZEOF_FIELD(struct SwiftNetIp, ip_len));

    HANDLE_CHECKSUM(buffer_header_location, current_tx_queue_node->packet_length - last_packet_off, &current_tx_queue_node->network_data, current_tx_queue_node->current_chunk_index == 0);

    SWIFTNET_SEND_PACKET(&current_tx_queue_node->network_data, buffer_header_location, current_tx_queue_node->packet_length - last_packet_off, current_tx_queue_node->current_chunk_index == 0, goto drop_packet);

    cleanup_sent_packet(buffer_header_location, current_tx_queue_node->temp_data_buffer, data_exchange_size);

    // Start sending lost packets
    current_tx_queue_node->sending_lost_chunks = true;

    if(current_tx_queue_node->processing_lost_chunks) goto get_node;

request_lost_chunks:
    current_tx_queue_node->lost_chunks_index = 0;
    current_tx_queue_node->processing_lost_chunks = 0;

    printf("request buffer data dump: ");
    for (uint32_t i = 0; i < GET_PREPEND_SIZE(&current_tx_queue_node->network_data) + PACKET_HEADER_SIZE + sizeof(struct SwiftNetPacketMetadata); i++) {
        printf("%d ", current_tx_queue_node->request_lost_packets_buffer[i]);
    }
    printf("\n");

    *(uint16_t*)(IP_HEADER_LOCATION(current_tx_queue_node->request_lost_packets_buffer, &current_tx_queue_node->network_data) + offsetof(struct SwiftNetIp, ip_sum)) = htons(0);
    memset(CHUNK_METADATA_LOCATION(current_tx_queue_node->request_lost_packets_buffer, &current_tx_queue_node->network_data) + offsetof(struct SwiftNetChunkMetadata, checksum), 0x00, SIZEOF_FIELD(struct SwiftNetChunkMetadata, checksum));

    HANDLE_CHECKSUM(current_tx_queue_node->request_lost_packets_buffer, 0, &current_tx_queue_node->network_data, true);

    SWIFTNET_SEND_INTERNAL_PACKET(&current_tx_queue_node->network_data, current_tx_queue_node->request_lost_packets_buffer, 0, true, goto drop_packet);
    gettimeofday(&tv, NULL);
    current_tx_queue_node->last_request_time = (uint32_t)(tv.tv_sec * 1000 + tv.tv_usec / 1000);


check_lost_chunks:
    status = atomic_load_explicit(&current_tx_queue_node->packet_sending->updated, memory_order_acquire);
    
    switch (status) {
        case NO_UPDATE: 
            gettimeofday(&tv, NULL);
            if(current_tx_queue_node->last_request_time + 250 < (uint32_t)(tv.tv_sec * 1000 + tv.tv_usec / 1000)) goto request_lost_chunks;
                        
            goto get_node;
        case UPDATED_LOST_CHUNKS:
            atomic_store_explicit(&current_tx_queue_node->packet_sending->updated, NO_UPDATE, memory_order_release);
            current_tx_queue_node->processing_lost_chunks = 1;
            goto process_lost_chunks;
        case SUCCESSFULLY_RECEIVED:
            atomic_store_explicit(&current_tx_queue_node->packet_sending->updated, NO_UPDATE, memory_order_release);
            goto completed_packet_send;
    }


process_lost_chunks:
    if(current_tx_queue_node->lost_chunks_index == current_tx_queue_node->packet_sending->lost_chunks_size) goto request_lost_chunks;
    current_tx_queue_node->current_chunk_index = current_tx_queue_node->packet_sending->lost_chunks[current_tx_queue_node->lost_chunks_index];
    current_tx_queue_node->lost_chunks_index++;
    if(current_tx_queue_node->current_chunk_index + 1 == current_tx_queue_node->chunk_amount) goto send_last_chunk; 
    else goto send_chunk;

completed_packet_send:
    printf("completed packet send\n");
    if (current_tx_queue_node->tx_queue_connection->num_packets_sending == 1) current_tx_queue_node->tx_queue_connection->connection_allocated = 0;
    current_tx_queue_node->tx_queue_connection->num_packets_sending--;

    remove_node(current_tx_queue_node);
    goto get_node;

drop_packet:
    PRINT_ERROR("Packet Dropped\n");
    if (current_tx_queue_node->tx_queue_connection->num_packets_sending == 1) current_tx_queue_node->tx_queue_connection->connection_allocated = 0;
    current_tx_queue_node->tx_queue_connection->num_packets_sending--;
    remove_node(current_tx_queue_node);
    goto get_node;

exit_thread:
    return NULL;
}

void swiftnet_send_packet(
    const uint16_t target_maximum_transmission_unit,
    const struct SwiftNetPortInfo port_info,
    struct SwiftNetPacketBuffer* const packet,
    const uint32_t packet_length,
    struct in_addr* const target_addr,
    struct SwiftNetHashMap* const packets_sending,
    const struct SwiftNetEtherHeader eth_hdr,
    const struct SwiftNetNetworkData network_data,
    const bool wait,
    struct TxQueueConnection* tx_queue_connection
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , struct RequestSent* const request_sent
        , const bool response
        , const uint16_t request_packet_id
    #endif
) {
    uint16_t mtu;
    uint32_t chunk_amount;
    uint16_t packet_id;
    uint8_t prepend_size;
    #ifndef SWIFT_NET_DISABLE_REQUESTS
    uint8_t packet_type;
    #endif


    mtu = MIN(target_maximum_transmission_unit, maximum_transmission_unit);

    #ifndef SWIFT_NET_DISABLE_DEBUGGING
        if (check_debug_flag(SWIFTNET_DEBUG_PACKETS_SENDING)) {
            send_debug_message("Sending packet: {\"destination_ip_address\": \"%s\", \"destination_port\": %d, \"packet_length\": %d}\n", inet_ntoa(*target_addr), port_info.destination_port, packet_length);
        }
    #endif

    #ifndef SWIFT_NET_DISABLE_REQUESTS
        if (response == true) {
            packet_id = request_packet_id;
        } else {
            packet_id = (uint16_t)rand();
        }

        if (request_sent != NULL) {
            struct RequestSentKey* hashmap_key_mem;


            request_sent->packet_id = packet_id;

            LOCK_ATOMIC_DATA_TYPE(&requests_sent.atomic_lock);

            hashmap_key_mem = allocator_allocate(&request_sent_key_allocator);
            *hashmap_key_mem = (struct RequestSentKey){.packet_id = packet_id};

            hashmap_insert(hashmap_key_mem, sizeof(struct RequestSentKey), request_sent, &requests_sent);

            UNLOCK_ATOMIC_DATA_TYPE(&requests_sent.atomic_lock);
        }
    #else
        packet_id = (uint16_t)rand();
    #endif

    #ifndef SWIFT_NET_DISABLE_REQUESTS
    packet_type = (response ? RESPONSE : request_sent == NULL ? MESSAGE : REQUEST);
    #endif

    chunk_amount = calculate_chunk_amount(packet_length, mtu);

    prepend_size = GET_PREPEND_SIZE(&network_data);

    struct TxQueueNode new_node = (struct TxQueueNode){
        .prepend_size = prepend_size,
        .packet_type = packet_type,
        .mtu = mtu,
        .packet_id = packet_id,
        .port_info = port_info,
        .packet = packet,
        .chunk_amount = chunk_amount,
        .packet_length = packet_length,
        .target_addr = target_addr,
        .eth_hdr = eth_hdr,
        .network_data = network_data,
        .tx_queue_connection = tx_queue_connection,
        .sending_lost_chunks = false,
        #ifndef SWIFT_NET_DISABLE_REQUESTS
            .request_sent = request_sent,
            .response = response,
            .request_packet_id = request_packet_id
        #endif
    };

    struct SwiftNetChunkMetadata chunk_metadata;
    struct SwiftNetPacketMetadata packet_metadata;
    struct SwiftNetIp ip_header;
    struct PacketSendingKey* packet_sending_key;
    struct SwiftNetIp request_ip_header;
    struct SwiftNetChunkMetadata request_chunk_metadata;
    struct SwiftNetPacketMetadata request_packet_metadata;

    packet_metadata = construct_packet_metadata(
        packet_length,
        chunk_amount
    );

    chunk_metadata = construct_chunk_metadata(
        #ifndef SWIFT_NET_DISABLE_REQUESTS
        packet_type,
        #else
        MESSAGE,
        #endif
        0,
        port_info
    );

    new_node.chunk_data_size = mtu - PACKET_HEADER_SIZE;

    ip_header = construct_ip_header(*target_addr, mtu, packet_id);

    new_node.packet_sending = allocator_allocate(&packet_sending_memory_allocator);
    if(unlikely(new_node.packet_sending == NULL)) {
        PRINT_ERROR("Failed to send a packet: exceeded maximum amount of sending packets at the same time");
        return;
    }

    LOCK_ATOMIC_DATA_TYPE(&packets_sending->atomic_lock);

    packet_sending_key = allocator_allocate(&packet_sending_key_allocator);
    *packet_sending_key = (struct PacketSendingKey){.packet_id = packet_id};

    *new_node.packet_sending = (struct SwiftNetPacketSending){
        .locked = false,
        .lost_chunks = NULL,
        .lost_chunks_size = 0,
        .packet_id = packet_id,
    };

    #ifndef DISABLE_DYNAMIC_RATE_LIMITING
    atomic_store_explicit(&new_node.packet_sending->current_send_delay, 50, memory_order_release);
    #endif
    atomic_store_explicit(&new_node.packet_sending->updated, NO_UPDATE, memory_order_release);

    hashmap_insert(packet_sending_key, sizeof(struct PacketSendingKey), new_node.packet_sending, packets_sending);

    UNLOCK_ATOMIC_DATA_TYPE(&packets_sending->atomic_lock);

    // construct request lost packets buffer
    request_ip_header = construct_ip_header(*target_addr, PACKET_HEADER_SIZE + sizeof(struct SwiftNetPacketMetadata), new_node.packet_sending->packet_id);

    request_chunk_metadata = construct_chunk_metadata(
        SEND_LOST_PACKETS_REQUEST,
        0,
        port_info
    );

    request_packet_metadata = construct_packet_metadata(0, 1);

    #ifdef SWIFT_NET_BACKEND_PCAP
    // prepare prepend buffer and exchange
    CONSTRUCT_EXISTING_PACKET(&ip_header, &chunk_metadata, &packet_metadata, &network_data, &eth_hdr, 0, new_node.prepend_buffer);
    CONSTRUCT_EXISTING_PACKET(&request_ip_header, &request_chunk_metadata, &request_packet_metadata, &network_data, &eth_hdr, 0, new_node.request_lost_packets_buffer);
    #endif

    tx_queue_connection->num_packets_sending++;

    append_node_to_worker(&new_node);

    if (wait) {
        uint16_t byte;
        uint8_t bit;

        byte = new_node.node_index / 64;
        bit = new_node.node_index % 64;

    check_completed:
        if(((*(tx_queue_worker_distributor.workers[new_node.worker_index].queue.used_bitmap + byte) & (UINT64_C(1) << bit)) == 0) || tx_queue_worker_distributor.workers[new_node.worker_index].queue.nodes[new_node.node_index].packet_id != packet_id) {
            return;
        }

        usleep(10000);

        goto check_completed;
    }
}

void swiftnet_client_send_packet(struct SwiftNetClientConnection* const client, struct SwiftNetPacketBuffer* restrict const packet, const uint32_t bytes_to_send) {
    swiftnet_send_packet(client->maximum_transmission_unit, client->port_info, packet, bytes_to_send, &client->server_addr, &client->packets_sending, client->eth_header, client->network_data, false, client->tx_queue_connection
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , NULL, false, 0
    #endif
    );
}

void swiftnet_server_send_packet(struct SwiftNetServer* const server, struct SwiftNetPacketBuffer* restrict const packet, struct SwiftNetClientAddrData target, const uint32_t bytes_to_send) {
    struct SwiftNetPortInfo port_info;
    struct SwiftNetEtherHeader eth_hdr;

    port_info = (struct SwiftNetPortInfo){
        .destination_port = target.port,
        .source_port = server->server_port
    };

    memcpy(&eth_hdr, &server->eth_header, sizeof(eth_hdr));
    memcpy(&eth_hdr.ether_dhost, &target.mac_address, sizeof(eth_hdr.ether_dhost));

    swiftnet_send_packet(target.maximum_transmission_unit, port_info, packet, bytes_to_send, &target.sender_address, &server->packets_sending, eth_hdr, server->network_data, false, server->tx_queue_connection
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , NULL, false, 0
   #endif
    );
}

void swiftnet_client_send_packet_and_wait(struct SwiftNetClientConnection* const client, struct SwiftNetPacketBuffer* restrict const packet, const uint32_t bytes_to_send) {
    swiftnet_send_packet(client->maximum_transmission_unit, client->port_info, packet, bytes_to_send, &client->server_addr, &client->packets_sending, client->eth_header, client->network_data, true, client->tx_queue_connection
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , NULL, false, 0
    #endif
    );
}

void swiftnet_server_send_packet_and_wait(struct SwiftNetServer* const server, struct SwiftNetPacketBuffer* restrict const packet, struct SwiftNetClientAddrData target, const uint32_t bytes_to_send) {
    struct SwiftNetPortInfo port_info;
    struct SwiftNetEtherHeader eth_hdr;

    port_info = (struct SwiftNetPortInfo){
        .destination_port = target.port,
        .source_port = server->server_port
    };

    memcpy(&eth_hdr, &server->eth_header, sizeof(eth_hdr));
    memcpy(&eth_hdr.ether_dhost, &target.mac_address, sizeof(eth_hdr.ether_dhost));

    swiftnet_send_packet(target.maximum_transmission_unit, port_info, packet, bytes_to_send, &target.sender_address, &server->packets_sending, eth_hdr, server->network_data, true, server->tx_queue_connection
    #ifndef SWIFT_NET_DISABLE_REQUESTS
        , NULL, false, 0
   #endif
    );
}

