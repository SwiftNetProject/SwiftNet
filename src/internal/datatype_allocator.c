#include "internal.h"
#include <stdatomic.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static inline void free_stack_lock(struct SwiftNetMemoryAllocatorStack* const stack, struct SwiftNetMemoryAllocator* const allocator) {
    uint32_t byte;
    uint8_t bit;

    byte = stack->index / 64;
    bit = stack->index % 64;

    atomic_fetch_and_explicit(&allocator->occupied[byte], ~(UINT64_C(1) << bit), memory_order_acq_rel);
}

#ifdef SWIFT_NET_INTERNAL_TESTING
static inline void unlock_ptr_status(struct SwiftNetMemoryAllocatorStack* const stack) {
    atomic_store_explicit(&stack->accessing_ptr_status, false, memory_order_release);
}

static inline void lock_ptr_status(struct SwiftNetMemoryAllocatorStack* const stack) {
    bool target;


    target = false;

    goto acquire_lock;


acquire_lock:
    if(atomic_compare_exchange_strong_explicit(
        &stack->accessing_ptr_status,
        &target,
        true,
        memory_order_acquire,
        memory_order_relaxed
    )) {
        return;
    }

    target = false;

    goto acquire_lock;
}

static inline void set_memory_status(struct SwiftNetMemoryAllocator* const memory_allocator, void* const memory_location, const uint8_t status) {
    uint16_t stacks_allocated;
    uint16_t i;


    stacks_allocated = atomic_load_explicit(&memory_allocator->stacks_allocated, memory_order_acquire);

    for(i = 0; i < stacks_allocated; i++) {
        struct SwiftNetMemoryAllocatorStack* stack;
        uint8_t* casted_data;
        uint8_t* casted_memory_loc;
        uint32_t offset;
        uint32_t index;
        uint32_t byte;
        uint8_t bit;


        stack = atomic_load_explicit(&memory_allocator->stacks[i], memory_order_acquire);

        casted_data = stack->data;
        casted_memory_loc = memory_location;

        if(
            casted_memory_loc >= casted_data
            &&
            casted_memory_loc < casted_data + (memory_allocator->item_size * memory_allocator->chunk_item_amount)
        ) {
            offset = (uint32_t)(casted_memory_loc - casted_data);
            index = offset / memory_allocator->item_size;

            byte = index / 8;
            bit = index % 8;

            lock_ptr_status(stack);

            if(status) {
                *(stack->ptr_status + byte) |= (1u << bit);
            } else {
                *(stack->ptr_status + byte) &= ~(1u << bit);
            }

            unlock_ptr_status(stack);

            return;
        }
    }
}

static inline bool is_already_free(struct SwiftNetMemoryAllocator* const memory_allocator, void* const memory_location) {
    uint16_t stacks_allocated;
    uint16_t i;


    stacks_allocated = atomic_load_explicit(&memory_allocator->stacks_allocated, memory_order_acquire);

    for(i = 0; i < stacks_allocated; i++) {
        struct SwiftNetMemoryAllocatorStack* stack;
        uint8_t* casted_data;
        uint8_t* casted_memory_loc;
        uint32_t offset;
        uint32_t index;
        uint32_t byte;
        uint8_t bit;


        stack = atomic_load_explicit(&memory_allocator->stacks[i], memory_order_acquire);

        casted_data = stack->data;
        casted_memory_loc = memory_location;

        if(
            casted_memory_loc >= casted_data
            &&
            casted_memory_loc < casted_data + (memory_allocator->item_size * memory_allocator->chunk_item_amount)
        ) {
            offset = (uint32_t)(casted_memory_loc - casted_data);

            // Check if offset is invalid
            if (offset % memory_allocator->item_size != 0) {
                PRINT_ERROR("Freeing non-base pointer %p {\"offset\": %u}", memory_location, offset);
                exit(EXIT_FAILURE);
            }

            index = offset / memory_allocator->item_size;

            byte = index / 8;
            bit = index % 8;

            lock_ptr_status(stack);

            if(((*(stack->ptr_status + byte)) & (1u << bit)) != 0) {
                unlock_ptr_status(stack);

                return false;
            } else {
                unlock_ptr_status(stack);

                return true;
            }
        }
    }

    return false;
}
#endif

// Type is either 0/1 - 1 = allocation - 0 = freeing
struct SwiftNetMemoryAllocatorStack* find_free_pointer_stack(struct SwiftNetMemoryAllocator* const allocator, const uint8_t type) {
    uint16_t stacks_allocated;
    uint64_t bitmap;
    uint16_t first_free;
    uint64_t invalid_bitmap;
    uint64_t new_bitmap;
    uint32_t stack_size;
    bool valid_size;
    struct SwiftNetMemoryAllocatorStack* stack;
    uint32_t current_bitmap_index;


    current_bitmap_index = 0;

    stacks_allocated = atomic_load_explicit(&allocator->stacks_allocated, memory_order_acquire);

load_bitmap:
    invalid_bitmap = 0x00;

    bitmap = atomic_load_explicit(&allocator->occupied[current_bitmap_index], memory_order_acquire);

find_free_stack:
    if((bitmap | invalid_bitmap) == UINT64_MAX) {
        current_bitmap_index++;
        if (current_bitmap_index == atomic_load_explicit(&allocator->stacks_limit, memory_order_acquire) / 64) current_bitmap_index = 0;
        goto load_bitmap;
    } else {
        first_free = (uint16_t)__builtin_ctzll(~(bitmap | invalid_bitmap));
    }

    if(first_free >= stacks_allocated) {
        return NULL;
    }

    new_bitmap = bitmap | (UINT64_C(1) << first_free);

    if(!atomic_compare_exchange_strong_explicit(&allocator->occupied[current_bitmap_index], &bitmap, new_bitmap, memory_order_acquire, memory_order_relaxed)) {
        goto find_free_stack;
    }

    stack = atomic_load_explicit(&allocator->stacks[first_free], memory_order_acquire);

    // process stack
    stack_size = atomic_load_explicit(&stack->size, memory_order_acquire);

    valid_size = type == 0 ? (stack_size < allocator->chunk_item_amount) : (stack_size <= allocator->chunk_item_amount && stack_size > 0);

    if(valid_size) {
        return stack;
    } else {
        free_stack_lock(stack, allocator);

        invalid_bitmap = invalid_bitmap | (1ULL << first_free);

        goto find_free_stack;
    }
}

struct SwiftNetMemoryAllocator allocator_create(const uint32_t item_size, const uint32_t chunk_item_amount) {
    void* allocated_memory;
    void* pointers_memory;
    void* occupied_memory;
    void* stacks_memory;
    struct SwiftNetMemoryAllocatorStack* first_stack;
    struct SwiftNetMemoryAllocator new_allocator;
    uint32_t i;


    occupied_memory = calloc(64, sizeof(void*));
    stacks_memory = calloc(64, sizeof(void*));

    allocated_memory = malloc(item_size * chunk_item_amount);
    pointers_memory = malloc(chunk_item_amount * sizeof(void*));

    if(unlikely(allocated_memory == NULL || pointers_memory == NULL)) {
        PRINT_ERROR("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }

    first_stack = malloc(sizeof(struct SwiftNetMemoryAllocatorStack));
    if(unlikely(first_stack == NULL)) {
        PRINT_ERROR("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }

    first_stack->data = allocated_memory;
    first_stack->pointers = pointers_memory;
    first_stack->size = chunk_item_amount;
    first_stack->index = 0;

    new_allocator = (struct SwiftNetMemoryAllocator){
        .item_size = item_size,
        .chunk_item_amount = chunk_item_amount,
        .stacks_allocated = 1,
        .occupied = occupied_memory,
        .stacks = stacks_memory
    };

    atomic_store_explicit(&new_allocator.stacks_limit, 64, memory_order_release);

    new_allocator.stacks[0] = first_stack;

    atomic_store_explicit(&new_allocator.occupied[0], 0x00, memory_order_release);

    for(i = 0; i < chunk_item_amount; i++) {
        (*((void **)pointers_memory + i) = (uint8_t*)allocated_memory + (i * item_size));
    }

    ASAN_POISON(first_stack->data, new_allocator.item_size * chunk_item_amount);

    atomic_store_explicit(&new_allocator.scaling_stacks, 0, memory_order_release);
    atomic_store_explicit(&new_allocator.creating_stack, STACK_CREATING_UNLOCKED, memory_order_release);

    #ifdef SWIFT_NET_INTERNAL_TESTING
        atomic_store_explicit(&first_stack->accessing_ptr_status, false, memory_order_release);
        first_stack->ptr_status = calloc(sizeof(uint8_t), (chunk_item_amount / 8) + 1);
    #endif

    return new_allocator;
}

static void scale_stacks_limit(struct SwiftNetMemoryAllocator* const memory_allocator) {
    _Atomic(uint64_t)* new_occupied_bitmap_addr;
    _Atomic(struct SwiftNetMemoryAllocatorStack*)* new_stack_pointers_addr;
    bool locked;
    bool expecting;
    uint32_t stacks_limit;


    expecting = true;
    locked = false;
    while(!atomic_compare_exchange_strong_explicit(&memory_allocator->scaling_stacks, &locked, expecting, memory_order_acquire, memory_order_relaxed)) {
        locked = false;
        expecting = false;
    }

    if (!expecting) {
        return;
    }

    stacks_limit = atomic_load_explicit(&memory_allocator->stacks_limit, memory_order_acquire);
    stacks_limit *= 2; // Make modifiable incremental via memory allocation scale definition
    atomic_store_explicit(&memory_allocator->stacks_limit, stacks_limit, memory_order_release);

    new_occupied_bitmap_addr = realloc(memory_allocator->occupied, sizeof(_Atomic(uint64_t)) * ((stacks_limit + 63) / 64));
    new_stack_pointers_addr = realloc(memory_allocator->stacks, stacks_limit * sizeof(void*));

    memory_allocator->occupied = new_occupied_bitmap_addr;
    memory_allocator->stacks = new_stack_pointers_addr;


    UNLOCK_ATOMIC_DATA_TYPE(&memory_allocator->scaling_stacks);

    return;
}

static void create_new_stack(struct SwiftNetMemoryAllocator* const memory_allocator) {
    uint8_t creating_unlocked;
    uint32_t chunk_item_amount;
    uint32_t item_size;
    void* allocated_memory;
    void* allocated_memory_pointers;
    struct SwiftNetMemoryAllocatorStack* stack;
    uint16_t stacks_allocated;
    uint32_t i;


    creating_unlocked = STACK_CREATING_UNLOCKED;

    goto acquire_creating_lock;


acquire_creating_lock:
    if(atomic_compare_exchange_strong_explicit(&memory_allocator->creating_stack, &creating_unlocked, STACK_CREATING_LOCKED, memory_order_acquire, memory_order_relaxed)) {
        goto allocate_stack;
    }

    creating_unlocked = STACK_CREATING_UNLOCKED;

    usleep(100);

    goto acquire_creating_lock;


allocate_stack:
    // check if max size of stacks has been reached
    if (memory_allocator->stacks_allocated == 64) {
        // reaching max stacks allocated
        scale_stacks_limit(memory_allocator);
    }

    chunk_item_amount = memory_allocator->chunk_item_amount;
    item_size = memory_allocator->item_size;

    allocated_memory = malloc(memory_allocator->item_size * chunk_item_amount);
    allocated_memory_pointers = malloc(chunk_item_amount * sizeof(void*));
    if(unlikely(allocated_memory == NULL || allocated_memory_pointers == NULL)) {
        PRINT_ERROR("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }

    stack = malloc(sizeof(struct SwiftNetMemoryAllocatorStack));
    if(unlikely(stack == NULL)) {
        PRINT_ERROR("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }

    stacks_allocated = atomic_load_explicit(&memory_allocator->stacks_allocated, memory_order_acquire);

    stack->pointers = allocated_memory_pointers;
    stack->data = allocated_memory;
    stack->size = chunk_item_amount;
    stack->index = stacks_allocated;

    for(i = 0; i < chunk_item_amount; i++) {
        ((void **)allocated_memory_pointers)[i] = (uint8_t*)allocated_memory + (i * item_size);
    }

    #ifdef SWIFT_NET_INTERNAL_TESTING
        atomic_store_explicit(&stack->accessing_ptr_status, false, memory_order_release);
        stack->ptr_status = calloc(sizeof(uint8_t), (chunk_item_amount / 8) + 1);
    #endif

    ASAN_POISON(stack->data, memory_allocator->item_size * chunk_item_amount);

    atomic_store_explicit(&memory_allocator->stacks[stacks_allocated], stack, memory_order_release);

    atomic_fetch_add_explicit(&memory_allocator->stacks_allocated, 1, memory_order_release);

    atomic_store_explicit(&memory_allocator->creating_stack, STACK_CREATING_UNLOCKED, memory_order_release);
}

void* allocator_allocate(struct SwiftNetMemoryAllocator* const memory_allocator) {
    struct SwiftNetMemoryAllocatorStack* valid_stack;
    uint32_t size;
    void** ptr_to_data;
    void* item_ptr;


start:
    valid_stack = find_free_pointer_stack(memory_allocator, 1);
    
    if(valid_stack == NULL) {
        create_new_stack(memory_allocator);

        goto start;
    }

    size = atomic_fetch_sub_explicit(&valid_stack->size, 1, memory_order_acq_rel) - 1;

    ptr_to_data = ((void**)valid_stack->pointers) + size;

    item_ptr = *ptr_to_data;

    #ifdef SWIFT_NET_INTERNAL_TESTING
        set_memory_status(memory_allocator, item_ptr, 1);
    #endif

    ASAN_UNPOISON(item_ptr, memory_allocator->item_size);
    free_stack_lock(valid_stack, memory_allocator);

    return item_ptr;
}

void allocator_free(struct SwiftNetMemoryAllocator* const memory_allocator, void* const memory_location) {
    struct SwiftNetMemoryAllocatorStack* free_stack;
    uint32_t size;
    #ifdef SWIFT_NET_INTERNAL_TESTING
    bool already_free;
    #endif

start:
    #ifdef SWIFT_NET_INTERNAL_TESTING
        already_free = is_already_free(memory_allocator, memory_location);

        if(already_free == true) {
            PRINT_ERROR("Pointer %p has already been freed", memory_location);
            exit(EXIT_FAILURE);
        }
    #endif

    free_stack = find_free_pointer_stack(memory_allocator, 0);
    if(free_stack == NULL) {
        usleep(1000);

        goto start;
    }

    size = atomic_fetch_add_explicit(&free_stack->size, 1, memory_order_acq_rel);

    ((void**)free_stack->pointers)[size] = memory_location;

    #ifdef SWIFT_NET_INTERNAL_TESTING
        set_memory_status(memory_allocator, memory_location, 0);
    #endif

    ASAN_POISON(memory_location, memory_allocator->item_size);
    free_stack_lock(free_stack, memory_allocator);
}

void allocator_destroy(struct SwiftNetMemoryAllocator* const memory_allocator
    #ifdef SWIFT_NET_INTERNAL_TESTING
        , const bool disable_internal_check
    #endif
) {
    uint16_t stacks_allocated;
    uint16_t stack_index;


    stacks_allocated = atomic_load_explicit(&memory_allocator->stacks_allocated, memory_order_acquire);

    for(stack_index = 0; stack_index < stacks_allocated; stack_index++) {
        struct SwiftNetMemoryAllocatorStack* current_stack;


        current_stack = atomic_load_explicit(&memory_allocator->stacks[stack_index], memory_order_acquire);

        free(current_stack->data);
        free(current_stack->pointers);

        #ifdef SWIFT_NET_INTERNAL_TESTING
            if(!disable_internal_check) {
                uint32_t total_items;
                uint32_t bytes;
                uint32_t byte;
                uint8_t bit;
                uint32_t idx;
                bool allocated;
                uint8_t mask;


                lock_ptr_status(current_stack);

                total_items = memory_allocator->chunk_item_amount;
                bytes = (total_items / 8) + 1;

                for(byte = 0; byte < bytes; byte++) {
                    mask = current_stack->ptr_status[byte];

                    if(mask == 0x00) {
                        continue;
                    }

                    for(bit = 0; bit < 8; bit++) {
                        idx = byte * 8 + bit;
                        if(idx >= total_items) {
                            break;
                        }

                        allocated = (mask & (1u << bit)) != 0;

                        if(allocated) {
                            PRINT_ERROR("Memory leak {\"item_size\": %d}", memory_allocator->item_size);
                            items_leaked++;
                            bytes_leaked += memory_allocator->item_size;
                        }
                    }
                }

                unlock_ptr_status(current_stack);
            }

            free(current_stack->ptr_status);
        #endif

        free(current_stack);
    }

    free(memory_allocator->occupied);
    free(memory_allocator->stacks);
}

