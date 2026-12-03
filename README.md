# MILP Model to find key-recovery Differential Meet-in-the-middle attacks on SIMON-like ciphers.

This repository holds the MILP model that was used to find the attacks against SIMON and SIMECK in the paper [Differential Meet-in-the-Middle Attacks on Feistel Ciphers](https://eprint.iacr.org/2025/1911), presented at Asiacrypt 2026. The paper can be cited with the following BibTeX entry :

```bibtex
@misc{cryptoeprint:2025/1911,
      author = {Bastien Michel and Dounia M'foukh and María Naya-Plasencia},
      title = {Differential Meet-in-the-Middle Attacks on Feistel Ciphers},
      howpublished = {Cryptology {ePrint} Archive, Paper 2025/1911},
      year = {2025},
      url = {https://eprint.iacr.org/2025/1911}
}
```

### Content of the folder :
- main.py <-- *3-LAUNCH* this file to search for an attack.

- MILP_model_diff_MITM_Simonlike.py : contains the complete MILP model.

- gurobi_licence.py : optional Web Licence Service (WLS) loader  <-- *1-COMPLETE*. With a standard Gurobi licence (academic named-user / gurobi.lic), you do NOT need to touch this file.

- display.py : contains the display functions, one for the terminal display and one for the pdf generation.

- parameters_folder
    - your_parameters <-- *2-COMPLETE* this file with your own attack parameters.
    - other files : these are the parameters files used to find the attacks described in the paper; you can use them as examples to complete the 'your_parameters' file.
    The name of each file corresponds directly to its attack in the paper.
    If you want to run a search for an optimal attack with one of these models, replace 'your_parameters' on line 9 of the main function with the name of the file you want to test.

- figures_folder : contains the generated pdf figures; it initially contains all the attack figures used in the paper <-- *4-RESULTS*.

- solution.csv : csv file containing the results of the MILP feasible model for display

### Gurobi licence :
The code works with any valid Gurobi licence.
- Standard licence (academic named-user, or any `gurobi.lic`) : nothing to do. Gurobi finds it automatically (default location or `GRB_LICENSE_FILE`), and the model uses the default environment.
- Web Licence Service (WLS) : provide credentials either via the environment variables `GRB_WLSACCESSID` / `GRB_WLSSECRET` / `GRB_LICENSEID`, or via a gitignored `gurobi_wls_local.json` in this folder (see `gurobi_wls_local.json.example`). These are then passed to the Gurobi environment.

### Search for an attack :
    Step 1 : (WLS only) set up credentials as described above ; a standard academic licence needs nothing here.
    Step 2 : COMPLETE the your_parameters file, or change the parameters file used in main.py (line 9).
    Step 3 : LAUNCH the main.py file.
    Step 4 : the results are displayed in the terminal, and a pdf figure is generated if requested in the parameters file.


### Parameters of an attack (see the your_parameters.py file in /parameters_folder)
To help you fill in this file, you can read the example files that led to the attacks of the paper.
- *block_size* : size of the block of the targeted cipher instance. (int)
- *key_size* : size of the key of the targeted cipher instance. (int)
- *distinguisher_size* : number of rounds covered by your distinguisher. (int)
- *distinguisher_probability* : absolute value of the base-2 exponent of your distinguisher probability (e.g. 2^{-4} -> 4). (float)
- *distinguisher_active_input_bits* : list of active bits in the input difference of the distinguisher; the leftmost bit is index 0. (list of int)
- *distinguisher_active_output_bits* : list of active bits in the output difference of the distinguisher; the leftmost bit is index 0. (list of int)
- *structure_size* : number of rounds covered by the structure. (int)
- *upper_part_size* : number of rounds covered by the upper part. (int)
- *lower_part_size* : number of rounds covered by the lower part. (int)
- *first_branch_shift* : shift of the first branch of your SIMON-like Feistel construction (8 for SIMON). (int)
- *second_branch_shift* : shift of the second branch of your SIMON-like Feistel construction (1 for SIMON). (int)
- *third_branch_shift* : shift of the third branch of your SIMON-like Feistel construction (2 for SIMON). (int)
- *key_schedule_linearity* : 1 if your key schedule is linear (extra key guesses can then be filtered in the match), 0 otherwise. (boolean)
- *state_test* : 1 to enable state-tests, 0 to disable them. (boolean)
- *probabilistic_key_recovery* : 1 to enable the probabilistic upper and lower parts, 0 to disable them. (boolean)
- *non_free_access_model* : 1 to include the memory-access cost in the time complexity, 0 otherwise. (boolean)
- *pdf_display* : 1 to generate a pdf figure of the attack, 0 otherwise. (boolean)
- *pdf_name* : name of the pdf file generated in the /figures_folder folder. (str)

### Terminal display
Once the MILP model is optimized, if it is feasible the parameters of the attack are displayed in the terminal as follows :

--- UPPER/LOWER part parameters --- \
size : number of rounds covered by the upper/lower part. \
key : number of key bits guessed in the upper/lower part. \
state test : number of state bits guessed (state-test) in the upper/lower part. \
filtered state test : number of state-tests of the upper/lower part that can be filtered in the match (almost linear). \
proba key rec : number of probabilistic cancellations in the upper/lower part. \
memory : memory complexity of the upper/lower part. \
complexity : time complexity of computing the upper/lower part (in encryption units). \
\
--- MATCH and Structure parameters --- \
structure_size : number of rounds covered by the structure. \
fix number : number of fixed elements (F) inside the structure. \
fix_on_first_round : number of fixed elements (F) in the plaintext (first state of the structure) (used for the data improvements). \
filtered differences : number of differences filtered in the structure during the match. \
key quantity : total number of subkey bits recovered during the attack (key guesses, filtered state-tests and structure differences). \
complexity match : time complexity of the match step (in encryption units). \
 \
number of rounds attacked : total number of rounds attacked. \
time of encryption : time complexity of the attack in encryption-equivalent operations (upper + lower + match phases). \
non-free memory-access complexity : time cost of accessing the memory during the attack (only shown when non_free_access_model = 1). \
final time complexity : total time complexity including the memory-access cost (only shown when non_free_access_model = 1). \
memory complexity : memory complexity of the attack. \
data complexity : data complexity of the attack. \


### Version requirement :
All this code has been tested with Python 3.10.12 and Gurobi 12.0.0. The required modules and their tested versions are listed in `requirements.txt` (install with `pip install -r requirements.txt`).

### LICENCE :
This project is released under the MIT License. See the `LICENSE` file for the full text.
