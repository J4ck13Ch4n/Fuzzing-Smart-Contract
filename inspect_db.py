import chromadb
import sys
import os

def main():
    # Đường dẫn đến database (tương đối từ thư mục chạy script)
    db_path = "./vulseye_data/chroma_db"
    
    if not os.path.exists(db_path):
        print(f"[!] Không tìm thấy database tại: {db_path}")
        return

    print(f"[*] Đang kết nối đến database tại: {db_path}...")
    
    try:
        # Khởi tạo Client
        client = chromadb.PersistentClient(path=db_path)
        
        # Lấy Collection
        collection_name = "security_lessons"
        collection = client.get_collection(collection_name)
        
        count = collection.count()
        print(f"[+] Đã kết nối thành công!")
        print(f"[+] Collection: '{collection_name}'")
        print(f"[+] Tổng số bài học (Documents): {count}")
        
    except Exception as e:
        print(f"[!] Lỗi kết nối: {e}")
        return

    while True:
        print("\n" + "="*40)
        print("MENU QUẢN LÝ REASONING BANK")
        print("="*40)
        print("1. Liệt kê tất cả bài học (List All)")
        print("2. Tìm kiếm bài học tương đồng (Semantic Search)")
        print("3. Thoát")
        
        choice = input("Nhập lựa chọn (1-3): ").strip()

        if choice == '1':
            # Lấy tất cả dữ liệu
            data = collection.get()
            ids = data['ids']
            docs = data['documents']
            metas = data['metadatas']
            
            if not ids:
                print("\n[!] Database trống.")
                continue

            print(f"\n--- DANH SÁCH BÀI HỌC ({len(ids)}) ---")
            for i, doc in enumerate(docs):
                meta_info = metas[i] if metas else "{}"
                print(f"\n[{i+1}] ID: {ids[i]}")
                print(f"    Metadata: {meta_info}")
                print(f"    Nội dung: {doc}")
                print("-" * 20)
                
        elif choice == '2':
            query = input("\nNhập nội dung cần tìm (Ví dụ: 'reentrancy risk'): ")
            if not query: continue
            
            print(f"\n[*] Đang tìm kiếm: '{query}'...")
            try:
                results = collection.query(
                    query_texts=[query],
                    n_results=3 # Lấy top 3 kết quả
                )
                
                print("\n--- KẾT QUẢ TÌM KIẾM ---")
                if not results['documents']:
                    print("[!] Không tìm thấy kết quả nào.")
                else:
                    # results là list lồng nhau do hỗ trợ batch query
                    docs_list = results['documents'][0]
                    distances_list = results['distances'][0]
                    metas_list = results['metadatas'][0]
                    
                    for i, doc in enumerate(docs_list):
                        dist = distances_list[i]
                        # Distance càng thấp càng giống (trong Chroma mặc định là L2 hoặc Cosine distance)
                        print(f"\n[Top {i+1}] Độ sai biệt (Distance): {dist:.4f}")
                        print(f"    Metadata: {metas_list[i]}")
                        print(f"    Nội dung: {doc}")
            except Exception as e:
                print(f"[!] Lỗi truy vấn: {e}")
                
        elif choice == '3':
            print("\nTạm biệt!")
            break
        else:
            print("\n[!] Lựa chọn không hợp lệ.")

if __name__ == "__main__":
    main()
