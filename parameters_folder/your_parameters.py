# This file contains all the parameters for the MILP model and the display function
# fill it with your own parameters

attack_parameters = {
    "block_size" : 16, #int
    "key_size" : 32, #int

    "distinguisher_size" : 3, #int
    "distinguisher_probability" : 4, #float
    "distinguisher_active_input_bits" : [2, 8], #list left bit is considered 0
    "distinguisher_active_output_bits" : [0, 10], #list left bit is considered 0

    "structure_size" : 3, #int
    "upper_part_size" : 4, #int
    "lower_part_size" : 4, #int

    "first_branch_shift" : 8, #int
    "second_branch_shift" : 1, #int
    "third_branch_shift" : 2, #int

    "key_schedule_linearity" : 1, #boolean, 1 for a linear key schedule, 0 otherwise
    "state_test" : 1, #boolean, 1 to enable state test, 0 to block them
    "probabilistic_key_recovery" : 1, #boolean, 1 to enable probabilisitc key recovery, 0 to block them
    "non_free_access_model" : 1, #boolean, 1 to also lower bound the time complexity by a realistic memory-access cost model, 0 otherwise

    "pdf_display" : 1, #boolean, 1 to generate a pdf picture, 0 otherwise
    "pdf_name" : "simon_16-32" #str
}
