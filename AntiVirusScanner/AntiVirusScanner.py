import os
import tkinter
from tkinter import DISABLED, NORMAL, filedialog
import yara
import requests
import time
import hashlib

g_filepath = ""

def virus_total_check():
    url = "https://www.virustotal.com/vtapi/v2/file/scan"
    
    params = {"apikey": "5f889b7566fb64af84c36cf53c01897e00952a9b7805aec049f9b4b72a15c27d"}

    global g_filepath

    filename = os.path.basename(g_filepath)
    
    files = {"file": (filename, open(g_filepath, "rb"))}

    response = requests.post(url, files=files, params=params).json()

    scan_id = response["scan_id"]

    response_code = int(response["response_code"])

    if response_code != 1:
        label_result_string.set("Oops! Something has gone wrong!")
        return

    response_code = 0

    while(response_code != 1):
        reporturl = "https://www.virustotal.com/vtapi/v2/file/report?resource=" + scan_id

        no_content_in_response = 204
        response = requests.get(reporturl, params=params)
        if response.status_code != no_content_in_response:
            response = response.json()
            response_code = response["response_code"]
        time.sleep(1)

    result = response["positives"]
    
    virus_list = []

    
    if result == 0:
        label_result_string.set("No viruses found")
    else:
        for scan in response["scans"]:
            if response["scans"][scan]["detected"] == True:
                virus_list.append(response["scans"][scan]["result"])
        result_string = str(result) + " viruses found, please be careful! \r\n List of viruses found:"
        for virus in virus_list:
            result_string = result_string + "\r\n " + virus
        
        label_result_string.set(result_string)



def yara_check():
    script_path = os.path.abspath(__file__)
    script_dir = os.path.dirname(script_path)
    rules = yara.compile(filepaths={
                                   "namespace1": script_dir + "\\Yara_Rules_Set\\EK_Angler.yar",
                                   "namespace2": script_dir + "\\Yara_Rules_Set\\EK_Blackhole.yar",
                                   "namespace3": script_dir + "\\Yara_Rules_Set\\EK_BleedingLife.yar",
                                   "namespace4": script_dir + "\\Yara_Rules_Set\\EK_Crimepack.yar",
                                   "namespace5": script_dir + "\\Yara_Rules_Set\\EK_Eleonore.yar"
                                   })

    matches = rules.match(g_filepath)

    if len(matches) == 0:
        label_result_string.set("No viruses found")
    else:
        result_string = "Be careful! A virus detected! \r\n"
        label_result_string.set(result_string)

def file_Hash(filepath):
    algoritm = "MD5"
    hash_func = hashlib.new(algoritm)
    
    with open(filepath, 'rb') as file:
        while chunk := file.read(8192):
            hash_func.update(chunk)
    
    return hash_func.hexdigest()


def hash_check():
    virus_hash_list_url = "https://virusshare.com/hashfiles/VirusShare_00000.md5"
    virus_hash_list = requests.get(virus_hash_list_url)
    virus_hash_list = virus_hash_list.content.decode()
    virus_hash_list= virus_hash_list[virus_hash_list.rindex("#") + 2:]
    
    global g_filepath
    file_hush = file_Hash(g_filepath)

    if virus_hash_list.find(file_hush) != -1:
        label_result_string.set("Be careful! This file is a virus!")
    else:
        label_result_string.set("No viruses found")


def file_search():
    global g_filepath;
    g_filepath = tkinter.filedialog.askopenfilename(initialdir = "/",
											  title = "Select a File",
											  filetypes = (("all files",
															"*.*"),
															("Text files",
															"*.txt*")))

    label_file_name.set("The file choosen is: " + g_filepath)
    label_result_string.set("In which way would you like to check it?")
    VirusTotal_check_button["state"] = NORMAL
    VirusTotal_check_button.configure(background="gold")    
    Yara_check_button["state"] = NORMAL
    Yara_check_button.configure(background="gold")    
    Hash_check_button["state"] = NORMAL
    Hash_check_button.configure(background="gold")


root = tkinter.Tk()
root.geometry("500x375")
root.winfo_height = 100
root.configure(background="#C8E9F2")
label_file_name = tkinter.StringVar()
label_for_file_name = tkinter.Label(root, textvariable=label_file_name)
label_for_file_name.configure(background="#C8E9F2")
label_for_file_name.configure(font=("Arial", 14))
label_for_file_name.pack()

label_result_string = tkinter.StringVar()
label_result = tkinter.Label(root, textvariable=label_result_string)
label_result.configure(background="#C8E9F2")
label_result.configure(font=("Arial", 14))
label_result.pack()

frame = tkinter.Frame(root, pady=10, background="#C8E9F2")
frame.pack();

choose_file_button = tkinter.Button(frame,
						            text = "Choose file",
						            command=file_search,
                                    anchor="center",
                                    bd=3,
                                    cursor="hand2",
                                    disabledforeground="gray",
                                    font=("Arial", 14),
                                    height=2,
                                    justify="center",
                                    padx=10,
                                    pady=5,
                                    width=15,
                                    wraplength=100,
                                    background="gold")
choose_file_button.pack()

VirusTotal_check_button = tkinter.Button(root,
						               text = "VirusTotal",
						               command=virus_total_check,
                                       anchor="center",
                                       bd=3,
                                       cursor="hand2",
                                       disabledforeground="gray",
                                       font=("Arial", 14),
                                       height=2,
                                       justify="center",
                                       padx=10,
                                       pady=5,
                                       width=15,
                                       wraplength=100,
                                       background="light grey")
VirusTotal_check_button.pack()
VirusTotal_check_button["state"] = DISABLED

Yara_check_button = tkinter.Button(root,
						               text = "Yara Rules",
						               command=yara_check,
                                       anchor="center",
                                       bd=3,
                                       cursor="hand2",
                                       disabledforeground="gray",
                                       font=("Arial", 14),
                                       height=2,
                                       justify="center",
                                       padx=10,
                                       pady=5,
                                       width=15,
                                       wraplength=100,
                                       background="light grey")
Yara_check_button.pack()
Yara_check_button["state"] = DISABLED

Hash_check_button = tkinter.Button(root,
						               text = "Hash",
						               command=hash_check,
                                       anchor="center",
                                       bd=3,
                                       cursor="hand2",
                                       disabledforeground="gray",
                                       font=("Arial", 14),
                                       height=2,
                                       justify="center",
                                       padx=10,
                                       pady=5,
                                       width=15,
                                       wraplength=100,
                                       background="light grey")
Hash_check_button.pack()
Hash_check_button["state"] = DISABLED

root.mainloop()
